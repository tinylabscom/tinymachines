//! Native-KVM CLI witness. The mailbox init and fixture app are not the cold images.

use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tm_audit::{Backend, Event, MailboxEvent, MailboxOutcome, MailboxReason, Outcome, Recovery};
use tm_client::{Client, LocalEndpoint, PackageDigest, Signer};

use super::{NATIVE, Operator, Sandbox, TestResult};

// Every read verifies the terminal receipt *and* replays the on-disk signed journal.
struct Evidence {
    root: PathBuf,
    trust: Vec<u8>,
    backend: Backend,
}

impl Evidence {
    fn closed(&self, id: &str, outcome: Outcome) -> TestResult<Box<tm_audit::VerifiedReceipt>> {
        let Recovery::Closed(receipt) =
            tm_audit::inspect_journal(&self.root.join(id), &self.trust)?
        else {
            return Err(format!("incomplete attempt {id}").into());
        };
        assert_eq!(receipt.attempt_id(), id);
        assert_eq!(receipt.outcome(), outcome);
        Ok(receipt)
    }

    fn stopped(&self, id: &str, app: PackageDigest) -> TestResult {
        let launch = self.closed(id, Outcome::ConfirmedStop)?;
        assert_eq!(launch.scope().expected_application, app);
        assert_eq!(launch.machine().ok_or("no machine")?.backend, self.backend);
        assert!(launch.events().contains(&Event::Ready));
        assert_eq!(launch.events().last(), Some(&Event::GuestPoweredOff));
        Ok(())
    }
}

fn text<'a>(report: &'a Value, key: &str) -> TestResult<&'a str> {
    report[key]
        .as_str()
        .ok_or_else(|| format!("no {key} in {report}").into())
}

fn json(operator: &Operator, args: &[&str], success: bool) -> TestResult<Value> {
    let output = operator.invoke(args).arg("--json").output()?;
    assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// How a run's VMM is confined: the operator's installed selection. A test names
/// it; nothing here detects it.
struct Provider {
    table: String,
}

impl Provider {
    fn selected(program: &Path, pin: PackageDigest, sandbox: Sandbox) -> Self {
        let table = format!(
            "[firecracker]\nprogram = '{}'\nsha384 = '{pin}'\n{}",
            program.display(),
            sandbox.config()
        );
        Self { table }
    }
}

// Don't leave a detached VM running on assertion failure.
struct Run<'a>(&'a Operator, &'a str);

impl Drop for Run<'_> {
    fn drop(&mut self) {
        let _ = self.0.cli(&["machine", "stop", self.1]);
    }
}

// Reap the foreground owner / wait client even on startup or teardown failure.
struct Process(Option<Child>);

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Process {
    fn finish(mut self) -> TestResult<Value> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.0.as_mut().unwrap().try_wait()?.is_none() {
            assert!(Instant::now() < deadline, "CLI did not exit after stop");
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = self.0.take().unwrap().wait_with_output()?;
        assert!(output.status.success(), "{output:?}");
        Ok(serde_json::from_slice(&output.stdout)?)
    }
}

/// Install the operator's signed machine for `run --detach`.
fn install(operator: &Operator, provider: &Provider) -> TestResult<PackageDigest> {
    let home = operator.0.join("home");
    DirBuilder::new().mode(0o700).create(&home)?;
    let application = fs::read(operator.0.join("app.tinymachine"))?;
    let boot_base = fs::read(operator.0.join("app.boot"))?;
    let machine = tm_runtime::machine::MachineMembers {
        application: &application,
        boot_base: &boot_base,
    };
    fs::write(operator.0.join("sealed.tinymachine"), machine.encode()?)?;
    for name in ["fixture.toml", "boot-fixture.toml"] {
        fs::copy(operator.0.join(name), home.join(name))?;
    }
    let app_pin = PackageDigest::of(&application);
    let base_pin = tm_client::boot_digest(&boot_base)?;
    fs::write(
        home.join("installed.toml"),
        format!(
            "expected_application = '{app_pin}'\nexpected_boot_bundle = '{base_pin}'\n\
         max_vcpus = 1\nmax_memory_mib = 128\n\
         [app]\ntrust = 'fixture.toml'\npublisher = 'fixture'\nminimum_generation = 1\n\
         [base]\ntrust = 'boot-fixture.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
         {}",
            provider.table
        ),
    )?;
    // Operator inputs must not be group writable, whatever this user's umask is.
    for name in ["installed.toml", "fixture.toml", "boot-fixture.toml"] {
        fs::set_permissions(home.join(name), fs::Permissions::from_mode(0o600))?;
    }
    fs::write(operator.0.join("listing"), [1])?;
    Ok(app_pin)
}

/// The installed runs' evidence. Its key appears with the first launch.
fn installed_evidence(operator: &Operator) -> TestResult<Evidence> {
    let state = operator.0.join("home/state");
    Ok(Evidence {
        root: state.join("evidence"),
        trust: fs::read(state.join("keys/evidence.public"))?,
        backend: operator.1.backend(),
    })
}

fn detached(operator: &Operator, provider: &Provider) -> TestResult {
    let app_pin = install(operator, provider)?;
    let start = json(
        operator,
        &["machine", "run", "--detach", "sealed.tinymachine"],
        true,
    )?;
    let id = text(&start, "run_id")?;
    let _cleanup = Run(operator, id);
    assert_eq!(start["status"], "running");
    let evidence = installed_evidence(operator)?;
    // Set this user's key aside: the command then signs with a new one, which
    // the run was not started with.
    let keys = operator.0.join("home/state/keys");
    let kept = ["client.pkcs8", "client.public"]
        .map(|name| (keys.join(name), keys.join(format!("{name}.kept"))));
    for (key, aside) in &kept {
        fs::rename(key, aside)?;
    }
    let denied = json(
        operator,
        &["machine", "call", id, "--input", "listing"],
        false,
    )?;
    let refusal = evidence.closed(
        text(&denied, "attempt_id")?,
        Outcome::Mailbox(MailboxOutcome::Refused(MailboxReason::WrongCaller)),
    )?;
    assert!(
        !refusal
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );
    for verb in ["logs", "wait", "stop"] {
        json(operator, &["machine", verb, id], false)?;
    }
    for (key, aside) in &kept {
        fs::rename(aside, key)?;
    }
    let call = json(
        operator,
        &["machine", "call", id, "--input", "listing"],
        true,
    )?;
    let listing = text(&call, "reply")?;
    assert!(listing.starts_with("listing /\n"), "{call}");
    let receipt = evidence.closed(
        text(&call, "attempt_id")?,
        Outcome::Mailbox(MailboxOutcome::Replied),
    )?;
    assert_eq!(receipt.scope().expected_application, app_pin);
    let logs = json(operator, &["machine", "logs", id], true)?;
    let stdout: String = logs["output"]
        .as_array()
        .ok_or("no log chunks")?
        .iter()
        .filter(|chunk| chunk["source"] == "stdout")
        .map(|chunk| text(chunk, "text"))
        .collect::<TestResult<Vec<_>>>()?
        .concat();
    assert_eq!(stdout, listing);

    let wait = Process(Some(
        operator
            .command()
            .args(["--json", "machine", "wait", id])
            .stdout(Stdio::piped())
            .spawn()?,
    ));
    let stopped = json(operator, &["machine", "stop", id], true)?;
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(wait.finish()?, stopped);
    evidence.stopped(id, app_pin)?;
    assert_eq!(json(operator, &["machine", "logs", id], true)?, logs);
    Ok(())
}

fn foreground(primary: &Operator, peer: &Operator) -> TestResult {
    let evidence = Evidence {
        root: primary.0.join("evidence"),
        trust: fs::read(primary.0.join("evidence.pub"))?,
        backend: primary.1.backend(),
    };
    let primary_pin = PackageDigest::of(&fs::read(primary.0.join("app.tinymachine"))?);
    let peer_pin = PackageDigest::of(&fs::read(peer.0.join("app.tinymachine"))?);
    let socket = primary.0.join("s");
    let socket_arg = socket.to_str().ok_or("socket path")?;
    fs::write(primary.0.join("grant"), tm_client::generate_key()?)?;
    fs::write(primary.0.join("observer"), tm_client::generate_key()?)?;
    fs::write(primary.0.join("listing"), [1])?;
    let mut serve = Process(Some(
        primary
            .driver()
            .args([
                "--json",
                "serve",
                "app.tinymachine",
                "--config",
                "run.toml",
                "--submissions",
                "6",
                "--socket",
                socket_arg,
                "--credential",
                "grant",
                "--observe-credential",
                "observer",
                "--allow-peer-messages",
                "--peer-application",
            ])
            .arg(peer.0.join("app.tinymachine"))
            .arg("--peer-config")
            .arg(peer.0.join("run.toml"))
            .stdout(Stdio::piped())
            .spawn()?,
    ));

    let deadline = Instant::now() + Duration::from_secs(30);
    let bad = Signer::load(&tm_client::generate_key()?)?;
    loop {
        if serve.0.as_mut().unwrap().try_wait()?.is_some() {
            return Err(format!("serve exited before readiness: {:?}", serve.finish()).into());
        }
        let address = socket.with_extension("endpoint");
        if socket.exists() && address.exists() {
            let at: Value = serde_json::from_slice(&fs::read(address)?)?;
            let endpoint = LocalEndpoint {
                socket: &socket,
                signer: &bad,
                host: serde_json::from_value(at["host"].clone())?,
                run_id: text(&at, "run_id")?,
                application: serde_json::from_value(at["application"].clone())?,
            };
            match Client::local().call_mailbox(&endpoint, b"") {
                Ok(report) => {
                    let denied = MailboxOutcome::Refused(MailboxReason::WrongCaller);
                    assert_eq!(report.outcome(), denied);
                    evidence.closed(report.attempt_id(), Outcome::Mailbox(denied))?;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => (),
                Err(e) => return Err(e.into()),
            }
        }
        assert!(Instant::now() < deadline, "mailbox did not listen");
        std::thread::sleep(Duration::from_millis(10));
    }
    let submit = |verb, input| {
        json(
            primary,
            &[
                "mailbox",
                verb,
                "--input",
                input,
                "--credential",
                "grant",
                "--socket",
                socket_arg,
            ],
            true,
        )
    };
    let call = submit("call", "listing")?;
    assert!(text(&call, "reply")?.starts_with("listing /\n"));
    let receipt = evidence.closed(
        text(&call, "attempt_id")?,
        Outcome::Mailbox(MailboxOutcome::Replied),
    )?;
    let primary_epoch = receipt
        .mailbox_request()
        .ok_or("no call identity")?
        .current_epoch;
    // Only the two launches are open. A launch's first eight ID bytes are its epoch.
    let mut peer_epochs = Vec::new();
    for entry in fs::read_dir(&evidence.root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && matches!(
                tm_audit::inspect_journal(&entry.path(), &evidence.trust)?,
                Recovery::Incomplete
            )
        {
            let id = entry.file_name();
            let epoch =
                u64::from_str_radix(id.to_str().and_then(|s| s.get(..16)).ok_or("epoch")?, 16)?
                    .max(1);
            if epoch != primary_epoch {
                peer_epochs.push(epoch);
            }
        }
    }
    let [epoch] = peer_epochs.as_slice() else {
        return Err("expected one live peer".into());
    };
    let route = [&[7][..], &peer_pin.as_bytes()[..16], &epoch.to_be_bytes()].concat();
    fs::write(primary.0.join("route"), route)?;
    let routed = submit("call", "route")?;
    assert!(text(&routed, "reply")?.starts_with("listing /\n"));
    let origin = text(&routed, "attempt_id")?;
    let receipt = evidence.closed(origin, Outcome::Mailbox(MailboxOutcome::Replied))?;
    let target = receipt
        .events()
        .iter()
        .find_map(|event| match event {
            Event::Mailbox(MailboxEvent::PeerAdmitted { attempt }) => {
                Some(u128::from_be_bytes(*attempt))
            }
            _ => None,
        })
        .ok_or("no durable peer admission")?;
    let target = evidence.closed(
        &format!("{target:032x}"),
        Outcome::Mailbox(MailboxOutcome::Replied),
    )?;
    assert_eq!(target.scope().expected_application, peer_pin);
    let request = target.mailbox_request().ok_or("missing peer request")?;
    assert_eq!(
        request.origin_attempt,
        Some(u128::from_str_radix(origin, 16)?.to_be_bytes())
    );
    assert_eq!(request.current_epoch, *epoch);
    // The broker routed this itself; no one signed it.
    assert!(request.sender.is_none());

    watched_and_cancelled(primary, &evidence, socket_arg)?;

    let cast = submit("cast", "listing")?;
    assert_eq!(cast["status"], "accepted");
    assert_eq!(cast["durable"], true);
    assert!(cast.get("reply").is_none());
    let closed = serve.finish()?;
    assert_eq!(closed["status"], "confirmed_stop");
    evidence.stopped(text(&closed, "attempt_id")?, primary_pin)?;
    evidence.stopped(text(&closed["peer"], "attempt_id")?, peer_pin)?;
    let cast = evidence.closed(
        text(&cast, "attempt_id")?,
        Outcome::Mailbox(MailboxOutcome::Exited),
    )?;
    assert!(
        cast.events()
            .contains(&Event::Mailbox(MailboxEvent::Committed))
    );
    assert!(
        !cast
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );
    Ok(())
}

/// A viewer follows work while it runs, and work waiting behind it is cancelled.
fn watched_and_cancelled(primary: &Operator, evidence: &Evidence, socket: &str) -> TestResult {
    fs::write(primary.0.join("follow"), [3])?;
    let grant = ["--credential", "grant", "--socket", socket];
    let ran = |args: &[&str], success| json(primary, &[args, &grant].concat(), success);
    let long = ran(&["mailbox", "cast", "--input", "follow"], true)?;
    let long = text(&long, "attempt_id")?;
    let queued = ran(&["mailbox", "cast", "--input", "listing"], true)?;
    let queued = text(&queued, "attempt_id")?;
    assert_eq!(
        ran(&["mailbox", "cancel", queued], true)?["status"],
        "cancelled"
    );
    evidence.closed(queued, Outcome::Mailbox(MailboxOutcome::Cancelled))?;
    // Work that is already running cannot be taken back.
    ran(&["mailbox", "cancel", long], false)?;
    // The key that submits may not watch.
    ran(&["mailbox", "attach", long], false)?;
    // A viewer that arrives before the work has started is refused.
    let watch = ["--credential", "observer", "--socket", socket];
    let events = wait_until("a view of the running work", || {
        let viewed = primary
            .invoke(&[&["mailbox", "attach", long][..], &watch].concat())
            .arg("--json")
            .output()?;
        if !viewed.status.success() {
            return Ok(None);
        }
        let lines = String::from_utf8(viewed.stdout)?;
        let events: Result<Vec<Value>, _> = lines.lines().map(serde_json::from_str).collect();
        Ok(Some(events?))
    })?;
    assert_eq!(events.first().ok_or("no attachment")?["status"], "attached");
    assert!(events.iter().any(|event| {
        event["source"] == "stdout"
            && event["text"]
                .as_str()
                .is_some_and(|text| text.starts_with("fixture-log:"))
    }));
    let ended = events.last().ok_or("no attachment end")?;
    assert_eq!(ended["status"], "ended");
    assert_eq!(ended["output_complete"], true);
    evidence.closed(long, Outcome::Mailbox(MailboxOutcome::Exited))?;
    Ok(())
}

/// The pinned executable and the native mailbox guest this host was given.
struct Native {
    program: PathBuf,
    pin: PackageDigest,
    guest: [Vec<u8>; 3],
}

impl Native {
    fn from_env() -> TestResult<Self> {
        let program =
            fs::canonicalize(std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER")?)?;
        let pin = PackageDigest::of(&fs::read(&program)?);
        let dir = PathBuf::from(
            std::env::var_os("TM_FIRECRACKER_GUEST_DIR").ok_or("set TM_FIRECRACKER_GUEST_DIR")?,
        );
        let guest = [
            fs::read(dir.join("kernel"))?,
            fs::read(dir.join("initramfs.cpio"))?,
            fs::read(dir.join("fixture-app"))?,
        ];
        Ok(Self {
            program,
            pin,
            guest,
        })
    }

    fn operator(&self, name: &str) -> TestResult<Operator> {
        let [kernel, init, app] = &self.guest;
        Operator::new(name, NATIVE, [kernel, init, app])
    }
}

/// When the broker is killed.
#[derive(Clone, Copy, Debug)]
enum Kill {
    /// Its first sandbox process exists: the earliest point inside startup.
    FirstSandbox,
    /// At the fork of the VM's own sandbox.
    VmSandbox,
    /// The VMM has started and the run is not yet announced.
    VmmStarted,
    Serving,
}

/// A live process belonging to one run. One that has exited and is only waiting
/// to be reaped is not live, so it is never listed.
#[derive(Debug)]
struct Live {
    pid: u32,
    started: String,
    name: String,
    holds_kvm: bool,
    has_child: bool,
}

impl Live {
    /// Anything but a childless sandbox setup helper with no VM.
    fn is_vm(&self) -> bool {
        self.holds_kvm || self.has_child || self.name == "firecracker"
    }
}

/// State and start time, unless the process has exited (reaped or not).
fn running(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    (!matches!(*fields.first()?, "Z" | "X")).then(|| fields.get(19).map(|at| at.to_string()))?
}

fn children(pid: u32) -> Vec<u32> {
    let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    tasks
        .filter_map(|task| fs::read_to_string(task.ok()?.path().join("children")).ok())
        .flat_map(|list| {
            list.split_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Follow only this broker's tree. Seeing a guardian is not proof that
/// the provider below it has started.
fn namespace_launcher_below(pid: u32, payload: &[u8]) -> bool {
    children(pid).into_iter().any(|child| {
        fs::read(format!("/proc/{child}/cmdline")).is_ok_and(|bytes| {
            let mut argv = bytes.split(|b| *b == 0);
            argv.nth(1) == Some(tm_client::SANDBOX_SETUP_ARG.as_bytes())
                && argv.any(|arg| arg == payload)
        }) || namespace_launcher_below(child, payload)
    })
}

/// Every live process of the run whose private state directory has `marker` in
/// its path: the sandbox names it on its command line, and what runs inside has
/// it mounted. Orphans are found too, whoever adopted them.
fn processes(marker: &str) -> TestResult<Vec<Live>> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let Some(started) = running(pid) else {
            continue;
        };
        let path = PathBuf::from(format!("/proc/{pid}"));
        let names = |file| {
            fs::read(path.join(file))
                .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(marker))
        };
        if !names("cmdline") && !names("mountinfo") {
            continue;
        }
        // A process that exits while being read is no longer live.
        let (Ok(name), Ok(fds)) = (
            fs::read_to_string(path.join("comm")),
            fs::read_dir(path.join("fd")),
        ) else {
            // An error, not a panic: `Sweep` calls this while dropping.
            if running(pid).is_some() {
                return Err(format!("cannot inspect live process {pid}").into());
            }
            continue;
        };
        found.push(Live {
            pid,
            started,
            name: name.trim().to_string(),
            holds_kvm: fds
                .filter_map(|fd| fs::read_link(fd.ok()?.path()).ok())
                .any(|link| link.to_string_lossy().contains("kvm")),
            has_child: children(pid).into_iter().any(|c| running(c).is_some()),
        });
    }
    Ok(found)
}

/// The VMM below `pid`, if it has started. It reads only that process tree, so
/// a startup kill lands long before the guest is ready.
fn vmm_below(pid: u32) -> Option<(u32, String)> {
    children(pid).into_iter().find_map(|child| {
        let name = fs::read_to_string(format!("/proc/{child}/comm")).ok()?;
        if name.trim() == "firecracker" {
            Some((child, running(child)?))
        } else {
            vmm_below(child)
        }
    })
}

fn sigkill(pid: u32) -> TestResult<bool> {
    let status = std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()?;
    Ok(status.success())
}

// Every process here was started by this test; leave none behind on failure.
struct Sweep(String);

impl Drop for Sweep {
    fn drop(&mut self) {
        for process in processes(&self.0).unwrap_or_default() {
            let _ = sigkill(process.pid);
        }
    }
}

fn wait_until<T>(what: &str, mut check: impl FnMut() -> TestResult<Option<T>>) -> TestResult<T> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(value) = check()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::yield_now();
    }
}

/// A broker detaches from the test's process group and serves with no deadline,
/// and nothing of the run names it, so kill it if a failure leaves it running.
struct Broker {
    pid: u32,
    started: Option<String>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        if self.started.is_some() && running(self.pid) == self.started {
            let _ = sigkill(self.pid);
        }
    }
}

/// `run --detach`, returning the CLI and the broker it spawned.
fn detach(operator: &Operator) -> TestResult<(Process, Broker)> {
    let cli = Process(Some(
        operator
            .command()
            .env("TMPDIR", operator.0.join("tmp"))
            .args(["--json", "machine", "run", "--detach", "sealed.tinymachine"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let id = cli.0.as_ref().ok_or("no CLI")?.id();
    let pid = wait_until("the broker", || Ok(children(id).first().copied()))?;
    let started = running(pid);
    Ok((cli, Broker { pid, started }))
}

/// Kill one broker at `kill`, then require a fresh run to work. Returns how many
/// sandbox setup helpers without a VM outlived the broker.
fn killed_broker(native: &Native, provider: &Provider, kill: Kill) -> TestResult<usize> {
    let operator = native.operator(&format!("kb-{}", kill as u8))?;
    let marker = operator
        .0
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("operator directory")?
        .to_string();
    let _sweep = Sweep(marker.clone());
    let app_pin = install(&operator, provider)?;
    DirBuilder::new()
        .mode(0o700)
        .create(operator.0.join("tmp"))?;

    let (cli, guard) = detach(&operator)?;
    let broker = guard.pid;
    // A startup kill leaves the CLI to report; a serving run's has already exited.
    let (cli, run_id, vm) = match kill {
        Kill::FirstSandbox => {
            // The broker's child is only the guardian. Kill as soon as that has
            // forked the provider: waiting for its exec misses the setup window.
            wait_until("the readiness probe's sandbox", || {
                Ok(children(broker)
                    .into_iter()
                    .any(|guardian| !children(guardian).is_empty())
                    .then_some(()))
            })?;
            (Some(cli), None, None)
        }
        Kill::VmSandbox => {
            wait_until("the namespace launcher", || {
                Ok(namespace_launcher_below(broker, b"/vm/firecracker").then_some(()))
            })?;
            (Some(cli), None, None)
        }
        Kill::VmmStarted => {
            let vm = wait_until("the VMM", || Ok(vmm_below(broker)))?;
            (Some(cli), None, Some(vm))
        }
        Kill::Serving => {
            let start = cli.finish()?;
            let id = text(&start, "run_id")?.to_string();
            json(
                &operator,
                &["machine", "call", &id, "--input", "listing"],
                true,
            )?;
            let vm = processes(&marker)?
                .into_iter()
                .find(|p| p.name == "firecracker" && p.holds_kvm)
                .map(|p| (p.pid, p.started))
                .ok_or("no live VM holds KVM while serving")?;
            (None, Some(id), Some(vm))
        }
    };
    assert!(sigkill(broker)?, "the broker was already gone");
    let cli = cli.map(cli_output).transpose()?;
    wait_until("the broker to die", || {
        Ok(running(broker).is_none().then_some(()))
    })?;

    // The VM process itself, by identity, then anything else of this run.
    if let Some((pid, started)) = &vm {
        wait_until("the VM to die", || {
            Ok((running(*pid).as_ref() != Some(started)).then_some(()))
        })?;
    }
    let settle = Instant::now() + Duration::from_secs(2);
    let helpers = wait_until("the run's processes to die", || {
        let left = processes(&marker)?;
        let dead = left.is_empty() || Instant::now() >= settle;
        Ok((dead && !left.iter().any(Live::is_vm)).then_some(left))
    })?;

    // What the killed run is recorded as: never a clean stop.
    let evidence = installed_evidence(&operator)?;
    let attempt = match &run_id {
        // Its launch attempt; the call it answered has its own, closed one.
        Some(id) => evidence.root.join(id),
        None => sole_attempt(&evidence.root)?,
    };
    let still_open = || -> TestResult {
        let record = tm_audit::inspect_journal(&attempt, &evidence.trust)?;
        assert!(
            matches!(record, Recovery::Incomplete),
            "{kill:?}: the killed run was closed: {record:?}"
        );
        Ok(())
    };
    still_open()?;
    let listed = json(&operator, &["machine", "ps"], true)?;
    match &run_id {
        None => {
            let (ok, output) = cli.ok_or("no CLI result")?;
            assert!(!ok, "{kill:?}: killed during startup, yet: {output}");
            assert!(!output.contains("\"running\""), "{output}");
            assert_eq!(listed["runs"], serde_json::json!([]), "{kill:?}");
        }
        Some(id) => {
            assert_eq!(listed["runs"][0]["run_id"], id.as_str(), "{listed}");
            assert_eq!(listed["runs"][0]["state"], "lost", "{listed}");
            let waited = operator.command().args(["machine", "wait", id]).output()?;
            assert!(!waited.status.success(), "{waited:?}");
            let error = String::from_utf8_lossy(&waited.stderr);
            assert!(error.contains("lost: VM stop not confirmed"), "{error}");
        }
    }

    // The next run, with whatever the killed one left still in place.
    let (cli, _broker) = detach(&operator)?;
    let start = cli.finish()?;
    let id = text(&start, "run_id")?;
    let cleanup = Run(&operator, id);
    let call = json(
        &operator,
        &["machine", "call", id, "--input", "listing"],
        true,
    )?;
    assert!(text(&call, "reply")?.starts_with("listing /\n"), "{call}");
    json(&operator, &["machine", "stop", id], true)?;
    drop(cleanup);
    evidence.stopped(id, app_pin)?;
    still_open()?;

    for helper in &helpers {
        // Written past the test harness's capture, so a pass does not hide it.
        writeln!(
            std::io::stderr(),
            "finding: {kill:?}: outlived its broker: {helper:?}"
        )?;
        if running(helper.pid).as_ref() == Some(&helper.started) {
            sigkill(helper.pid)?;
        }
    }
    Ok(helpers.len())
}

fn sole_attempt(evidence: &Path) -> TestResult<PathBuf> {
    let mut attempts = Vec::new();
    for entry in fs::read_dir(evidence)? {
        let path = entry?.path();
        if path.join("audit").is_dir() {
            attempts.push(path);
        }
    }
    match <[PathBuf; 1]>::try_from(attempts) {
        Ok([attempt]) => Ok(attempt),
        Err(found) => Err(format!("expected one attempt, found {found:?}").into()),
    }
}

/// Whether a killed broker's `run --detach` succeeded, and everything it printed.
fn cli_output(mut cli: Process) -> TestResult<(bool, String)> {
    let child = cli.0.as_mut().ok_or("no CLI")?;
    wait_until("the CLI to exit", || Ok(child.try_wait()?))?;
    let output = cli.0.take().ok_or("no CLI")?.wait_with_output()?;
    let text = [output.stdout, output.stderr].concat();
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    ))
}

#[test]
#[ignore = "requires KVM, pinned Firecracker and a native mailbox guest"]
fn a_killed_broker_does_not_block_the_next_run() -> TestResult {
    let native = Native::from_env()?;
    let provider = Provider::selected(&native.program, native.pin, Sandbox::Default);
    for kill in [
        Kill::FirstSandbox,
        Kill::VmSandbox,
        Kill::VmmStarted,
        Kill::Serving,
    ] {
        let helpers = killed_broker(&native, &provider, kill)?;
        assert_eq!(helpers, 0, "{kill:?}: a live setup helper escaped cleanup");
    }
    Ok(())
}

#[test]
#[ignore = "requires KVM, pinned Firecracker and a native mailbox guest"]
fn native_signed_mailbox_cli_lifecycle() -> TestResult {
    native_mailbox(Sandbox::Default, "mb", "mp")
}

#[test]
#[ignore = "requires KVM, pinned Firecracker and a native mailbox guest"]
fn native_builtin_signed_mailbox_cli_lifecycle() -> TestResult {
    native_mailbox(Sandbox::Builtin, "mb-builtin", "mp-builtin")
}

#[test]
#[ignore = "requires Linux KVM, pinned Firecracker, ABI 2 guest and separate TM_FIRECRACKER_BUSY_APP"]
fn native_default_busy_stop() -> TestResult {
    busy_guest(Sandbox::Default, "busy", "stop")
}

#[test]
#[ignore = "requires Linux KVM, pinned Firecracker, ABI 2 guest and separate TM_FIRECRACKER_BUSY_APP"]
fn native_builtin_busy_stop() -> TestResult {
    busy_guest(Sandbox::Builtin, "busy-builtin", "stop")
}

#[test]
#[ignore = "requires Linux KVM, signed mailbox inputs and TM_FIRECRACKER_BUSY_APP"]
fn native_builtin_running_broker_death() -> TestResult {
    busy_guest(Sandbox::Builtin, "death-builtin", "kill-owner")
}

#[test]
#[ignore = "requires Linux KVM, signed mailbox inputs and TM_FIRECRACKER_BUSY_APP"]
fn native_default_running_broker_death() -> TestResult {
    busy_guest(Sandbox::Default, "death", "kill-owner")
}

fn busy_guest(sandbox: Sandbox, name: &str, action: &str) -> TestResult {
    let app = PathBuf::from(
        std::env::var_os("TM_FIRECRACKER_BUSY_APP").ok_or("set TM_FIRECRACKER_BUSY_APP")?,
    );
    let mut native = Native::from_env()?;
    native.guest[2] = fs::read(app)?;
    let mut operator = native.operator(name)?;
    operator.1 = sandbox;
    operator.configure(Some((&native.program, native.pin)))?;
    let cli = std::env::var_os("TM_TINYMACHINE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_tinymachine").into());
    let result = std::process::Command::new("python3")
        .args(["-I", "-c", include_str!("firecracker-busy-stop.py")])
        .arg(fs::canonicalize(cli)?)
        .arg(action)
        .current_dir(&operator.0)
        .env("TINYMACHINES_HOME", operator.0.join("home"))
        .env_remove("RUST_LOG")
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout)?;
    let evidence = Evidence {
        root: operator.0.join("evidence"),
        trust: fs::read(operator.0.join("evidence.pub"))?,
        backend: sandbox.backend(),
    };
    if action == "kill-owner" {
        assert_eq!(report["payload_exited"], true);
        let dir = evidence.root.join(text(&report, "run")?);
        assert!(dir.join("audit").is_dir());
        assert!(matches!(
            tm_audit::inspect_journal(&dir, &evidence.trust)?,
            Recovery::Incomplete
        ));
        println!("{name}: {report}");
        return Ok(());
    }
    // Linux distinguishes confirmed destruction from a confirmed *clean* stop.
    let reason = tm_audit::Reason::StopFailed;
    let launch = evidence.closed(text(&report, "run")?, Outcome::Failed(reason))?;
    let app_pin = PackageDigest::of(&fs::read(operator.0.join("app.tinymachine"))?);
    assert_eq!(launch.scope().expected_application, app_pin);
    assert_eq!(
        launch.scope().policy,
        Some(PackageDigest::of(&fs::read(operator.0.join("run.toml"))?))
    );
    assert_eq!(
        launch.machine().ok_or("no machine")?.backend,
        evidence.backend
    );
    assert!(launch.events().contains(&Event::Ready));
    assert_eq!(launch.events().last(), Some(&Event::HostDestroyed(reason)));
    let call = evidence.closed(
        text(&report, "call")?,
        Outcome::Mailbox(MailboxOutcome::Unknown(MailboxReason::Interrupted)),
    )?;
    assert_eq!(call.scope().expected_application, app_pin);
    assert_eq!(
        call.mailbox_request().ok_or("no invocation")?.current_epoch,
        u64::from_str_radix(&launch.attempt_id()[..16], 16)?.max(1)
    );
    assert!(
        call.events()
            .contains(&Event::Mailbox(MailboxEvent::Acknowledged))
    );
    assert!(!call.events().iter().any(|event| matches!(
        event,
        Event::Mailbox(MailboxEvent::ReplyObserved | MailboxEvent::ChildExited(_))
    )));
    println!("{name}: {report}");
    Ok(())
}

fn native_mailbox(sandbox: Sandbox, name: &str, peer_name: &str) -> TestResult {
    let native = Native::from_env()?;
    let mut primary = native.operator(name)?;
    primary.1 = sandbox;
    let provider = Provider::selected(&native.program, native.pin, sandbox);
    detached(&primary, &provider)?;
    let mut peer = native.operator(peer_name)?;
    peer.1 = sandbox;
    primary.allow_pair()?;
    for owner in [&primary, &peer] {
        owner.configure(Some((&native.program, native.pin)))?;
    }
    foreground(&primary, &peer)
}
