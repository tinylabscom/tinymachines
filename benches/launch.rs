//! Times VM launches against the project's launch targets.
//!
//! Each sample is one `tinymachine machine run` in its own process, and must end in a
//! confirmed VM stop. Both times start with the process, so they include what
//! happens before `main`. The first ends when the launcher has committed the
//! VM's readiness, and has the target. The second ends at the first output of
//! the program in it, after its input was also recorded and delivered.
//!
//! Exits unsuccessfully unless 95% of the launches in every row are under its target.

#[path = "support/report.rs"]
mod report;

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead as _, BufReader, IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_client::{Client, GuestArch, PackageDigest};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const COLD: Duration = Duration::from_millis(300);
const WARM: Duration = Duration::from_millis(50);
/// How long the host rests before each launch, as it would between real ones.
const IDLE: Duration = Duration::from_millis(200);
const MAC: bool = cfg!(target_os = "macos");

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("\nlaunch benchmark: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<bool> {
    let samples = match std::env::var("TM_BENCH_SAMPLES") {
        Ok(text) => text
            .parse()
            .ok()
            .filter(|&n| n > 0)
            .ok_or("TM_BENCH_SAMPLES must be a whole number above zero")?,
        Err(_) => 100,
    };
    let host = Host::new()?;

    println!("\nVM launch, from process start");
    println!(
        "{} · {}/{} · small signed guest, 1 vCPU, 128 MiB · {samples} launches per row\n",
        if MAC { "HVF" } else { "Firecracker" },
        std::env::consts::OS,
        std::env::consts::ARCH,
    );

    let fresh = sample("cold, fresh state", samples, || {
        host.reset()?;
        host.launch(false)
    })?;
    // The last fresh launch left accepted trust behind, so these are all repeats.
    let repeat = sample("cold, repeat", samples, || host.launch(false))?;
    let mut prepared = Vec::new();
    let mut warm_host = Warm::start(&host)?;
    let warm = sample("warm, from snapshot", samples, || {
        prepared.push(warm_host.wait()?);
        host.launch(true)
    })?;

    let lanes = [
        Lane::new("cold, fresh state", COLD, fresh),
        Lane::new("cold, repeat", COLD, repeat),
        Lane::new("warm, from snapshot", WARM, warm),
    ];
    report::table(
        &[
            "launch", "until", "p50", "p95", "p99", "max", "target", "over", "result",
        ],
        &lanes.iter().flat_map(Lane::rows).collect::<Vec<_>>(),
    );
    println!(
        "\n  The target is for a ready VM, and 95% of launches (p95) must be under it on a\n  \
         quiet host. First output also waits for the program and its input."
    );
    if let [first, next @ ..] = &mut prepared[..] {
        // Warm launches are only this fast because this was done before them.
        let first = report::human(*first);
        next.sort_unstable();
        match next.get(next.len() / 2) {
            Some(next) => println!(
                "  Before the first warm launch, a VM took {first} to boot, save and restore;\n  \
                 before each later one, {} (median) to restore.",
                report::human(*next)
            ),
            None => println!("  A VM took {first} to boot, save and restore before it."),
        }
    }
    Ok(lanes.iter().all(Lane::met))
}

/// Collect `count` timings, showing progress only on a terminal.
fn sample(
    name: &str,
    count: usize,
    mut launch: impl FnMut() -> Result<[Duration; 2]>,
) -> Result<[Vec<Duration>; 2]> {
    let mut terminal = std::io::stderr();
    let progress = terminal.is_terminal();
    let mut times = [Vec::new(), Vec::new()];
    for done in 1..=count {
        for (times, time) in times.iter_mut().zip(launch()?) {
            times.push(time);
        }
        if progress {
            write!(terminal, "\r\x1b[K  {name}: {done}/{count}")?;
        }
    }
    if progress {
        write!(terminal, "\r\x1b[K")?;
    }
    Ok(times)
}

/// The time that `percent` of the sorted `times` are within.
fn at(times: &[Duration], percent: usize) -> Duration {
    times[(times.len() * percent).div_ceil(100) - 1]
}

struct Lane {
    name: &'static str,
    target: Duration,
    /// Until ready and until first output, each sorted.
    times: [Vec<Duration>; 2],
}

impl Lane {
    fn new(name: &'static str, target: Duration, mut times: [Vec<Duration>; 2]) -> Self {
        times.iter_mut().for_each(|times| times.sort_unstable());
        Self {
            name,
            target,
            times,
        }
    }

    fn over(&self) -> usize {
        let [ready, _] = &self.times;
        ready.iter().filter(|&&t| t >= self.target).count()
    }

    fn met(&self) -> bool {
        at(&self.times[0], 95) < self.target
    }

    fn rows(&self) -> [Vec<String>; 2] {
        let row = |name: &str, until: &str, times: &[Duration]| {
            let mut row = vec![name.into(), until.into()];
            row.extend([50, 95, 99, 100].map(|percent| report::human(at(times, percent))));
            row
        };
        let [ready, output] = &self.times;
        let mut ready_row = row(self.name, "ready", ready);
        ready_row.extend([
            format!("< {} ms", self.target.as_millis()),
            format!("{}/{}", self.over(), ready.len()),
            if self.met() { "PASS" } else { "MISS" }.into(),
        ]);
        [ready_row, row("", "first output", output)]
    }
}

/// A private operator directory holding a signed machine and its policy.
struct Host {
    dir: PathBuf,
    binary: PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Host {
    fn new() -> Result<Self> {
        let (guest, kernel) = guest()?;
        let read = |name: &str| {
            let path = guest.join(name);
            fs::read(&path).map_err(|error| {
                let help = if MAC {
                    "; build the guest with `just coverage-fixtures`"
                } else {
                    ""
                };
                format!("{}: {error}{help}", path.display())
            })
        };
        let (kernel, initramfs, app) =
            (read(kernel)?, read("initramfs.cpio")?, read("fixture-app")?);

        // Often in memory on Linux, where a launch would never wait for a disk.
        let temp = match std::env::var_os("TMPDIR") {
            None if !MAC => "/var/tmp".into(),
            _ => std::env::temp_dir(),
        };
        let dir = temp.join(format!("tm-bench-{}", std::process::id()));
        private_dir(&dir)?;
        let mut host = Self {
            binary: env!("CARGO_BIN_EXE_tinymachine").into(),
            dir,
        };
        private_dir(&host.dir.join("home"))?;
        host.write("list-root", b"\x01")?;

        let arch = if cfg!(target_arch = "x86_64") {
            GuestArch::X86_64
        } else {
            GuestArch::Aarch64
        };
        let client = Client::at(host.dir.join("sealer"));
        let base = client.seal_boot_bundle_for(
            arch,
            &kernel,
            &initramfs,
            PackageDigest::of(b"launch benchmark"),
            &host.publisher("boot-fixture")?,
        )?;
        let app = client.seal_application_for(
            arch,
            &app,
            tm_client::boot_digest(&base)?,
            &host.publisher("fixture")?,
        )?;
        if MAC {
            host.install(&app, &base)?;
        } else {
            host.configure(&app, &base)?;
        }
        Ok(host)
    }

    /// Create a signing key and a trust snapshot for it in the home directory.
    fn publisher(&self, name: &str) -> Result<Vec<u8>> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "key generation")?;
        let public: String = pair
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.write(
            &format!("home/{name}.toml"),
            format!(
                "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\n\
                 valid_from = {now}\nvalid_until = {}\npublisher = \"{name}\"\n\
                 public_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
                now + 86400
            )
            .as_bytes(),
        )?;
        let key = pair.to_pkcs8v1().map_err(|_| "key export")?;
        Ok(key.as_ref().to_vec())
    }

    /// macOS: one installed machine file, launched as a user would.
    fn install(&mut self, app: &[u8], base: &[u8]) -> Result {
        let machine = tm_runtime::machine::MachineMembers {
            application: app,
            boot_base: base,
        }
        .encode()?;
        self.write("app.tinymachine", &machine)?;
        self.write(
            "home/installed.toml",
            format!(
                "expected_application = \"{}\"\nexpected_boot_bundle = \"{}\"\n\
                 max_vcpus = 1\nmax_memory_mib = 128\n\
                 [app]\ntrust = \"fixture.toml\"\npublisher = \"fixture\"\n\
                 minimum_generation = 1\n\
                 [base]\ntrust = \"boot-fixture.toml\"\npublisher = \"boot-fixture\"\n\
                 minimum_generation = 1\n",
                PackageDigest::of(app),
                tm_client::boot_digest(base)?
            )
            .as_bytes(),
        )?;
        // Hypervisor access needs a signed copy.
        let signed = self.dir.join("tinymachine");
        fs::copy(&self.binary, &signed)?;
        let status = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(format!("{ROOT}/crates/tm-vmm/examples/hvf.entitlements"))
            .arg(&signed)
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err("codesign failed".into());
        }
        self.binary = signed;
        Ok(())
    }

    /// Linux: an explicit run configuration, the only way to select Firecracker.
    fn configure(&self, app: &[u8], base: &[u8]) -> Result {
        let program = fs::canonicalize(
            std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER to its executable")?,
        )?;
        self.write("app.tinymachine", app)?;
        self.write("home/app.boot", base)?;
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "key generation")?;
        let key = pair.to_pkcs8v1().map_err(|_| "key export")?;
        self.write("home/evidence.key", key.as_ref())?;
        self.write(
            "home/run.toml",
            format!(
                "expected_application = \"{}\"\napp_trust = \"fixture.toml\"\n\
                 app_publisher = \"fixture\"\napp_minimum_generation = 1\n\
                 boot_bundle = \"app.boot\"\nboot_trust = \"boot-fixture.toml\"\n\
                 boot_publisher = \"boot-fixture\"\nboot_minimum_generation = 1\n\
                 max_vcpus = 1\nmax_memory_mib = 128\nevidence = \"state\"\n\
                 evidence_key = \"evidence.key\"\n\
                 [firecracker]\nprogram = \"{}\"\nsha384 = \"{}\"\n",
                PackageDigest::of(app),
                program.display(),
                PackageDigest::of(&fs::read(&program)?)
            )
            .as_bytes(),
        )
    }

    /// Forget accepted trust and past runs and, on macOS, the evidence key.
    fn reset(&self) -> Result {
        let state = self.dir.join("home/state");
        if state.exists() {
            fs::remove_dir_all(&state)?;
        }
        // An installed launch creates its own state; a configured one expects it.
        if !MAC {
            private_dir(&state)?;
        }
        Ok(())
    }

    fn command(&self, name: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .args(["machine", name, "./app.tinymachine"])
            .current_dir(&self.dir)
            .env("TINYMACHINES_HOME", self.dir.join("home"))
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .stdin(Stdio::null());
        if !MAC {
            command.args(["--config", "home/run.toml"]);
        }
        command
    }

    /// The times until the VM was ready and until the program's first output.
    fn launch(&self, warm: bool) -> Result<[Duration; 2]> {
        let mut command = self.command("run");
        // The fixture app lists its root for this, and `run` streams it.
        command.args(["--input", "list-root"]);
        if warm {
            command.arg("--require-warm");
        }
        // The launcher says on stderr when the VM is ready, and nothing else.
        command.env("RUST_LOG", "off,tm_runtime::launch::cold=info");
        // Preparing the last one left the processor running fast.
        std::thread::sleep(IDLE);
        let started = Instant::now();
        let mut run = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stderr = BufReader::new(run.stderr.take().ok_or("no errors from `run`")?);
        let ready = std::thread::spawn(move || -> std::io::Result<_> {
            let (mut text, mut ready) = (String::new(), None);
            while stderr.read_line(&mut text)? > 0 {
                if ready.is_none() && text.contains(" ready ready_us=") {
                    ready = Some(started.elapsed());
                }
            }
            Ok((ready, text))
        });
        let mut reports = BufReader::new(run.stdout.take().ok_or("no output from `run`")?);
        let mut text = String::new();
        reports.read_line(&mut text)?;
        let output = started.elapsed();
        reports.read_to_string(&mut text)?;
        let status = run.wait()?;
        let (ready, errors) = ready.join().map_err(|_| "reading errors panicked")??;
        // `--require-warm` already refuses a launch that would have to boot.
        match ready {
            Some(ready) if status.success() && !text.is_empty() => Ok([ready, output]),
            _ => Err(format!("a launch failed ({status}):\n{text}{errors}").into()),
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.dir.join(name))?
            .write_all(bytes)?;
        Ok(())
    }
}

/// The process that keeps the benchmark's machine warm.
struct Warm {
    process: Child,
    reports: BufReader<ChildStdout>,
}

impl Drop for Warm {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Warm {
    fn start(host: &Host) -> Result<Self> {
        let mut process = host
            .command("warm")
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()?;
        let reports = process.stdout.take().ok_or("no output from `warm`")?;
        Ok(Self {
            process,
            reports: BufReader::new(reports),
        })
    }

    /// Block until the next VM waits, and return what preparing it took.
    fn wait(&mut self) -> Result<Duration> {
        let mut line = String::new();
        self.reports.read_line(&mut line)?;
        serde_json::from_str::<serde_json::Value>(&line)
            .ok()
            .and_then(|report| report["prepared_us"].as_u64())
            .map(Duration::from_micros)
            .ok_or_else(|| format!("the machine is not warm: {line}").into())
    }
}

/// The guest directory for this host, and the name of its kernel file.
fn guest() -> Result<(PathBuf, &'static str)> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let dir = std::env::var_os("TM_BENCH_GUEST_DIR").map_or_else(
            || Path::new(ROOT).join(".fixtures/fixtures/mailbox"),
            Into::into,
        );
        return Ok((dir, "Image"));
    }
    if !cfg!(target_os = "linux") {
        return Err("needs Apple Silicon, or Linux with KVM and Firecracker".into());
    }
    if !Path::new("/dev/kvm").exists() {
        return Err("this Linux host has no /dev/kvm, so it cannot launch VMs".into());
    }
    let dir = std::env::var_os("TM_FIRECRACKER_GUEST_DIR")
        .ok_or("set TM_FIRECRACKER_GUEST_DIR to the built guest files")?;
    Ok((dir.into(), "kernel"))
}

fn private_dir(path: &Path) -> Result {
    DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
