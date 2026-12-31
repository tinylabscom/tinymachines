//! Opt-in admitted native CLI witness, separate from hermetic package checks.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

#[path = "support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Outcome, Reason, verify_checkpoint, verify_receipt};
use tm_client::PackageDigest;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "test nonce unavailable")?;
        let path =
            std::env::temp_dir().join(format!("tm-cold-cli-{:032x}", u128::from_ne_bytes(nonce)));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn entitled_cli(&self) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let bin = self.0.join("tinymachine");
        fs::copy(env!("CARGO_BIN_EXE_tinymachine"), &bin)?;
        let signing = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/crates/tm-vmm/examples/hvf.entitlements"
            ))
            .arg(&bin)
            .output()?;
        assert!(signing.status.success(), "{signing:?}");
        Ok(bin)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The CLI, keeping its local files beside its own scratch copy so a test
/// never reaches the developer's home. Tests may still choose another root.
/// One typed call to a workload served just for it, and the VM's confirmed stop.
fn call_once(
    client: &tm_client::Client,
    request: &tm_client::LaunchRequest<'_>,
    owner: &tm_client::LocalRun<'_>,
) -> Result<(tm_client::CallResult, tm_client::ColdRun), Box<dyn std::error::Error>> {
    // Short, so the socket path stays within the Unix address bound.
    let private = Scratch(std::env::temp_dir().join(format!("tmc-{}", std::process::id())));
    DirBuilder::new().mode(0o700).create(&private.0)?;
    let signer = software_signer()?;
    let public_key = signer.public_key().to_vec();
    let host = PackageDigest::of(tm_client::Signer::load(owner.evidence_key)?.public_key());
    let application = owner.trust.expected_application;
    let senders = |id: &PackageDigest| {
        (*id == PackageDigest::of(&public_key)).then(|| tm_client::Enrolled {
            name: "owner".into(),
            public_key: public_key.clone(),
            rights: tm_client::Rights {
                submit: true,
                observe: true,
                stop: true,
            },
        })
    };
    let socket = private.0.join("s");
    let (ready, listening) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| {
            let notify = move |run_id: &str, _| {
                let _ = ready.send(run_id.to_owned());
                Ok(())
            };
            client.serve_mailbox(
                request,
                owner,
                &socket,
                tm_client::LocalBrokerOptions::new(tm_client::SubmissionLimit::ONE)
                    .senders(Some(&senders))
                    .on_listening(Some(&notify)),
            )
        });
        let reply = listening
            .recv()
            .map_err(|_| std::io::Error::other("owner closed before listening"))
            .and_then(|run_id| {
                client.call_mailbox(
                    &tm_client::LocalEndpoint {
                        socket: &socket,
                        signer: &signer,
                        host,
                        run_id: &run_id,
                        application,
                    },
                    b"",
                )
            });
        let stopped = serving.join().map_err(|_| "owner panicked")??;
        Ok((reply?, stopped))
    })
}

/// A software key, so the tests never need the host's security hardware.
fn software_signer() -> Result<tm_client::Signer, Box<dyn std::error::Error>> {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "test key unavailable")?;
    Ok(tm_client::Signer::load(key.as_ref())?)
}

fn tinymachine(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.env("TINYMACHINES_HOME", binary.with_file_name("local"));
    command
}

fn run(binary: &Path, config: &Path, app: &Path, json: bool) -> std::io::Result<Output> {
    let mut command = tinymachine(binary);
    command
        .args(["machine", "run"])
        .arg(app)
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "debug")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
    if json {
        command.arg("--json");
    }
    command.output()
}

/// One software disk: the pack that carries it and where its image is prepared.
struct Pack {
    fixture_env: &'static str,
    name: &'static str,
    disk_mib: u64,
}

/// The software a witness seals, and what the signed entrypoint must get back
/// from it. The kernel and init come from the first pack's fixture directory.
struct Software {
    packs: &'static [Pack],
    /// Definitions for the startup app; Claude Code's version when empty.
    app: &'static str,
    reply: &'static str,
}

const CLAUDE_PACK: Pack = Pack {
    fixture_env: "TM_CLAUDE_HVF_FIXTURE_DIR",
    name: "claude",
    disk_mib: 448,
};

const PYTHON_PACK: Pack = Pack {
    fixture_env: "TM_PYTHON_FIXTURE_DIR",
    name: "python",
    disk_mib: 64,
};

const CLAUDE: Software = Software {
    packs: &[CLAUDE_PACK],
    app: "",
    reply: "2.1.337 (Claude Code)\n",
};

/// Alpine's CPython, run from its software disk with a script sealed into the
/// signed entrypoint. The disk holds the interpreter, its standard library and
/// the shared libraries it needs.
const PYTHON: Software = Software {
    packs: &[PYTHON_PACK],
    app: PYTHON_APP,
    reply: "3.14.11 333833500 ab6bf96c28da2d02\n",
};

/// Both disks in one machine: Python computes, then runs Claude Code.
const PYTHON_AND_CLAUDE: Software = Software {
    packs: &[CLAUDE_PACK, PYTHON_PACK],
    app: PYTHON_CLAUDE_APP,
    reply: "3.14.11 333833500 ab6bf96c28da2d02\n2.1.337 (Claude Code)\n",
};

/// The entrypoint's program, shared with the Firecracker disk test.
const PYTHON_APP: &str = include_str!("support/python-app.h");

const PYTHON_CLAUDE_APP: &str = concat!(
    r#"#define TM_EXPECTED "3.14.11 333833500 ab6bf96c28da2d02\n2.1.337 (Claude Code)\n"
#define TM_SCRIPT "subprocess.run(['/software/claude/lib/ld-linux-aarch64.so.1', '--library-path', " \
    "'/software/claude/lib', '/software/claude/claude', '--version'], check=True, " \
    "env={'HOME': '/tmp', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1'})\n"
"#,
    include_str!("support/python-app.h")
);

#[test]
fn native_sealed_python_computes_offline_from_a_pack() -> Result<(), Box<dyn std::error::Error>> {
    native_sealed_software_fixture(&PYTHON, None)
}

#[test]
fn native_sealed_python_runs_claude_from_a_second_pack() -> Result<(), Box<dyn std::error::Error>> {
    native_sealed_software_fixture(&PYTHON_AND_CLAUDE, None)
}

#[test]
fn native_sealed_claude_version_streams_through_mailbox_worker()
-> Result<(), Box<dyn std::error::Error>> {
    native_sealed_software_fixture(&CLAUDE, None)
}

/// One real model turn: the host holds the end-user key named by
/// `TM_CLAUDE_KEY_FILE`; the guest has only loopback and a placeholder.
#[test]
fn native_sealed_claude_completes_one_streamed_turn_with_a_host_held_key()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(key) = std::env::var_os("TM_CLAUDE_KEY_FILE") else {
        return Ok(());
    };
    native_sealed_software_fixture(&CLAUDE, Some(PathBuf::from(key).as_path()))
}

fn native_sealed_software_fixture(
    what: &Software,
    key_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::fs::File;
    use std::io::Write;
    use tm_package::pack::PackEvidence;
    use tm_runtime::boot::{SoftwareDisk, seal_fixture_with_software_mount};

    let Some(fixtures) = what
        .packs
        .iter()
        .map(|pack| native_input(pack.fixture_env).map(PathBuf::from))
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(());
    };
    let fixture = &fixtures[0];
    let pinned = |name, expected| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let bytes = fs::read(fixture.join(name))?;
        assert_eq!(PackageDigest::of(&bytes), expected, "unexpected {name}");
        Ok(bytes)
    };
    let kernel = pinned(
        "Image",
        "d21bc48e7df42da69b9e4d8c589098e6e4171e3f898543408e7a88f133d5a6f3a9c309480e14f06cde7db713c8d28895".parse()?,
    )?;
    let init = pinned(
        "mailbox-init",
        "53b737e899086784206e81350d2fe97e5e606198015a6b2893f0c274933b56968c961c1b0480f607a5d2d339b6c9c7f5".parse()?,
    )?;
    let scratch = Scratch::new()?;
    let bin = scratch.entitled_cli()?;
    let (boot_key, _) = witness_key(&scratch.0, "boot", "boot-fixture")?;
    witness_key(&scratch.0, "app", "fixture")?;
    let (_, evidence_public) = witness_key(&scratch.0, "evidence", "development-witness")?;
    let evidence = scratch.0.join("observations");
    DirBuilder::new().mode(0o700).create(&evidence)?;

    let mut disks = Vec::new();
    for (pack, fixture) in what.packs.iter().zip(&fixtures) {
        let disk = File::open(fixture.join("software.ext4"))?;
        // The publisher signs the root of the disk's block hashes, which the base repeats.
        let len = disk.metadata()?.len();
        let tree = tm_runtime::disk::Tree::of(&disk, len)?;
        std::io::Seek::rewind(&mut &disk)?;
        let software = SoftwareDisk {
            len: len.try_into()?,
            digest: tree.root(),
        };
        assert_eq!(software.len.get(), pack.disk_mib * 1024 * 1024);
        disks.push((pack.name, disk, tree, software));
    }
    let names: Vec<String> = what.packs.iter().map(|pack| pack.name.into()).collect();
    let publisher = "development-software-fixture";
    let path = scratch.0.join("startup.tinymachine");
    let initramfs = newc([("init", 0o100755, &init[..])]);
    let provenance = PackageDigest::of(b"development software witness");
    let (app_pin, base_pin, machine_digest) = {
        let builder = PathBuf::from(
            std::env::var_os("TM_NIX_BUILD_FIXTURE_DIR")
                .ok_or("a mailbox software fixture also requires the Nix builder fixture")?,
        );
        let (key, public) = witness_key(&scratch.0, "pack", publisher)?;
        let key =
            PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &key).map_err(|_| "pack fixture key")?;
        for (name, disk, _, software) in &disks {
            let public_key = hex(&public);
            let manifest = format!(
                "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = '{name}'\n\
                 contribution_kind = 'software_disk'\ncontribution_len = {}\n\
                 contribution_digest = '{}'\npublic_key = '{public_key}'\n[publisher]\nname = '{publisher}'\nkey_id = '{}'\n\
                 [target]\narch = 'aarch64'\nabi = '{}'\n\
                 [resources]\nminimum_memory_mib = 512\n",
                software.len,
                software.digest,
                PackageDigest::of(&public),
                tm_package::GuestTarget::fixture(tm_package::GuestArch::Aarch64).abi,
            );
            let signature = key
                .sign_msg(&[b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat())
                .map_err(|_| "pack fixture signature")?;
            let mut file = File::create_new(scratch.0.join(format!("{name}.tinypack")))?;
            file.write_all(
                &PackEvidence {
                    manifest: manifest.as_bytes(),
                    signature: signature.as_ref(),
                }
                .encode_prefix()?,
            )?;
            assert_eq!(std::io::copy(&mut &*disk, &mut file)?, software.len.get());
        }
        let base = seal_fixture_with_software_mount(
            tm_package::GuestArch::Aarch64,
            &kernel,
            &initramfs,
            provenance,
            &boot_key,
        )?;
        fs::write(scratch.0.join("parent.boot"), &base)?;
        let project = scratch.0.join("project");
        fs::create_dir(&project)?;
        // The builder compiles one file: inline the private pipe ABI the turn app shares with init.
        let turn = include_str!("support/claude-turn-app.c").replace(
            "#include \"../../tools/boot-bundle/mailbox-app.h\"",
            include_str!("../tools/boot-bundle/mailbox-app.h"),
        );
        fs::write(
            project.join("app.c"),
            if !what.app.is_empty() {
                [
                    what.app.as_bytes(),
                    include_bytes!("support/claude-startup-app.c"),
                ]
                .concat()
            } else if key_file.is_some() {
                turn.into_bytes()
            } else {
                include_bytes!("support/claude-startup-app.c").to_vec()
            },
        )?;
        fs::write(
            project.join("tinymachine.toml"),
            "entrypoint = '/bin/app'\n[source]\nproject = '.'\n[resources]\nmemory_mib = 512\n",
        )?;
        let config = scratch.0.join("build.toml");
        let builder_tables = builder_tables(&builder)?;
        let mut pack_sources = String::new();
        for name in &names {
            pack_sources.push_str(&format!(
                "[pack_sources.{name}]\narchive = '{name}.tinypack'\narchive_pin = '{}'\n\
                 [pack_sources.{name}.trust]\nsnapshot = 'pack.toml'\npublisher = '{publisher}'\nminimum_generation = 1\n",
                digest_file(&scratch.0.join(format!("{name}.tinypack")))?,
            ));
        }
        fs::write(
            &config,
            format!(
                "workload_base = 'parent.boot'\nworkload_base_pin = '{}'\napp_signing_key = 'app.der'\n\
             boot_signing_key = 'boot.der'\n\
             [workload_base_trust]\nsnapshot = 'boot.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
             [prepared_base_trust]\nsnapshot = 'boot.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
             {pack_sources}{builder_tables}",
                tm_client::boot_digest(&base)?,
            ),
        )?;
        let artifacts = scratch.0.join("dist");
        fs::create_dir(&artifacts)?;
        let published = artifacts.join("app.tinymachine");
        let shared = artifacts.join("shared");
        fs::create_dir(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))?;
        let build = |output: &Path| {
            let mut command = tinymachine(&bin);
            command.arg("build").arg(&project);
            for name in &names {
                command.args(["--pack", name]);
            }
            command
                .arg("--config")
                .arg(&config)
                .arg("--output")
                .arg(output)
                .arg("--json")
                .output()
        };
        let rejected = build(&shared.join("app.tinymachine"))?;
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stdout)
                .contains("output directory must not be writable")
        );
        // The operator's profile and its inputs do not need to be writable.
        // Only the CLI's own root does, for the record of the build.
        DirBuilder::new()
            .mode(0o700)
            .create(scratch.0.join("local"))?;
        fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o500))?;
        let built = build(&published);
        fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700))?;
        let built = built?;
        assert!(built.status.success(), "{built:?}");
        let report: serde_json::Value = serde_json::from_slice(&built.stdout)?;
        let pin = |field| -> Result<PackageDigest, Box<dyn std::error::Error>> {
            Ok(report[field]
                .as_str()
                .ok_or("missing build pin")?
                .trim_start_matches("sha384:")
                .parse()?)
        };
        assert_eq!(report["status"], "built");
        assert_eq!(
            report["input_base"],
            format!("sha384:{}", tm_client::boot_digest(&base)?)
        );
        assert_eq!(
            report["machine"],
            format!("sha384:{}", digest_file(&published)?)
        );
        fs::rename(&published, &path)?;
        let no_mount = tm_runtime::boot::seal_fixture_for(
            tm_package::GuestArch::Aarch64,
            &kernel,
            &initramfs,
            provenance,
            &boot_key,
        )?;
        fs::write(scratch.0.join("parent.boot"), &no_mount)?;
        let incompatible = fs::read_to_string(&config)?.replace(
            &tm_client::boot_digest(&base)?.to_string(),
            &tm_client::boot_digest(&no_mount)?.to_string(),
        );
        fs::write(&config, incompatible)?;
        let refused = tm_client::Client::local()
            .build_with(
                &project,
                &config,
                &bin,
                tm_client::BuildOverrides {
                    packs: Some(&names),
                    ..Default::default()
                },
            )
            .expect_err("a signed parent without mount support must refuse");
        assert!(
            refused
                .to_string()
                .contains("needs a base named disk-packs")
        );
        for name in &names {
            fs::remove_file(scratch.0.join(format!("{name}.tinypack")))?;
        }
        (pin("application")?, pin("base")?, pin("machine")?)
    };
    let config = scratch.0.join("run.toml");
    let mut wire = format!(
        r#"expected_application = "{app_pin}"
app_trust = "app.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_trust = "boot.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 512
evidence = "observations"
evidence_key = "evidence.der"
"#,
    );
    if let Some(key_file) = key_file {
        wire.push_str(&format!("model_credential = '{}'\n", key_file.display()));
    }
    // One trust entry for each pack the machine carries.
    for _ in what.packs {
        wire.push_str(&format!(
            "\n[[packs]]\ntrust = 'pack.toml'\npublisher = '{publisher}'\nminimum_generation = 1\n"
        ));
    }
    fs::write(&config, wire)?;
    let input = scratch.0.join("input");
    fs::write(
        &input,
        if key_file.is_some() {
            &b"Reply with exactly: OK"[..]
        } else {
            b"v"
        },
    )?;
    let output = tinymachine(&bin)
        .args(["machine", "run"])
        .arg(&path)
        .arg("--config")
        .arg(&config)
        .arg("--input")
        .arg(&input)
        .arg("--json")
        .output()?;
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let events: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let report = events.last().ok_or("missing launch result")?;
    assert_eq!(report["status"], "confirmed_stop");
    assert_eq!(report["source"], "cold");
    if key_file.is_none() {
        // The same machine from a saved VM, which already has its disks mounted.
        let reports = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes);
        let mut host = tinymachine(&bin)
            .args(["machine", "warm"])
            .arg(&path)
            .arg("--config")
            .arg(&config)
            .arg("--json")
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(host.stdout.take().ok_or("no reports")?),
            &mut line,
        )?;
        let mut warm = tinymachine(&bin);
        warm.args(["machine", "run", "--json", "--require-warm", "--config"])
            .arg(&config)
            .arg(&path);
        warm.arg("--input").arg(scratch.0.join("input"));
        let output = warm.output();
        host.kill()?;
        host.wait()?;
        let output = output?;
        assert!(output.status.success(), "{line}{output:?}");
        let warm = reports(&output.stdout)?;
        assert_eq!(warm["status"], "confirmed_stop");
        assert_eq!(warm["source"], "warm");
        assert_eq!(warm["stdout"], report["stdout"]);
        let attempt = warm["attempt_id"].as_str().ok_or("missing attempt ID")?;
        let receipt = verify_receipt(
            &fs::read(evidence.join(attempt).join("audit/execution.receipt"))?,
            &evidence_public,
            None,
        )?;
        let snapshot = receipt.machine().and_then(|machine| machine.snapshot);
        let snapshot = snapshot.ok_or("the receipt does not name the saved VM")?;
        assert_eq!(reports(line.as_bytes())?["snapshot"], snapshot.to_string());
    }
    let attempt = report["attempt_id"].as_str().ok_or("missing attempt ID")?;
    let audit = evidence.join(attempt).join("audit");
    let anchor = verify_checkpoint(&fs::read(audit.join("initial.root"))?, &evidence_public)?;
    let receipt = verify_receipt(
        &fs::read(audit.join("execution.receipt"))?,
        &evidence_public,
        Some(&anchor),
    )?;
    assert_eq!(receipt.outcome(), Outcome::ConfirmedStop);
    assert_eq!(receipt.machine().ok_or("missing machine")?.memory_mib, 512);
    if key_file.is_some() {
        let reply = report["stdout"].as_str().ok_or("missing output")?;
        assert!(reply.contains("OK"), "unexpected model reply");
        assert_eq!(report["output_complete"], true);
        let invocation = report["invocation_id"]
            .as_str()
            .ok_or("missing invocation ID")?;
        let audit = evidence.join(invocation).join("audit");
        let anchor = verify_checkpoint(&fs::read(audit.join("initial.root"))?, &evidence_public)?;
        let receipt = verify_receipt(
            &fs::read(audit.join("execution.receipt"))?,
            &evidence_public,
            Some(&anchor),
        )?;
        let model: Vec<_> = receipt
            .events()
            .iter()
            .filter_map(|event| match event {
                tm_audit::Event::Mailbox(
                    event @ (tm_audit::MailboxEvent::ModelDenied
                    | tm_audit::MailboxEvent::ModelFenced
                    | tm_audit::MailboxEvent::ModelCompleted
                    | tm_audit::MailboxEvent::ModelFailed),
                ) => Some(event.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            model,
            [
                tm_audit::MailboxEvent::ModelFenced,
                tm_audit::MailboxEvent::ModelCompleted
            ]
        );
        assert_eq!(
            receipt.outcome(),
            Outcome::Mailbox(tm_audit::MailboxOutcome::Exited)
        );
        eprintln!(
            "live Claude turn: {} reply bytes, model events {model:?}",
            reply.len()
        );
    } else {
        assert_eq!(report["stdout"], what.reply);
        assert_eq!(report["exit_status"], 0);
        assert_eq!(report["output_complete"], true);
        let invocation = report["invocation_id"]
            .as_str()
            .ok_or("missing invocation ID")?;
        let audit = evidence.join(invocation).join("audit");
        let anchor = verify_checkpoint(&fs::read(audit.join("initial.root"))?, &evidence_public)?;
        let receipt = verify_receipt(
            &fs::read(audit.join("execution.receipt"))?,
            &evidence_public,
            Some(&anchor),
        )?;
        assert_eq!(receipt.attempt_id(), invocation);
        assert_eq!(
            receipt.outcome(),
            Outcome::Mailbox(tm_audit::MailboxOutcome::Exited)
        );
    }
    for (name, _, _, software) in &disks {
        eprintln!("{name} witness disk {}", software.digest);
    }
    eprintln!("machine {machine_digest}, app {app_pin}, base {base_pin}; {report}");
    Ok(())
}

fn builder_tables(builder: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let owner = fs::read_to_string(builder.join("owner-build.toml"))?;
    let (_, tail) = owner
        .split_once("[builder]")
        .ok_or("builder table missing")?;
    let mut config: toml::Table = toml::from_str(&format!("[builder]{tail}"))?;
    let table = config["builder"].as_table_mut().ok_or("builder table")?;
    for field in ["manifest", "signature", "kernel", "payload", "base", "lock"] {
        let path = builder.join(table[field].as_str().ok_or("builder file")?);
        table.insert(field.into(), path.to_str().ok_or("path encoding")?.into());
    }
    let trust = table
        .get_mut("trust")
        .and_then(toml::Value::as_table_mut)
        .ok_or("builder trust")?;
    let path = builder.join(trust["snapshot"].as_str().ok_or("builder snapshot")?);
    trust.insert(
        "snapshot".into(),
        path.to_str().ok_or("path encoding")?.into(),
    );
    Ok(toml::to_string(&config)?)
}

trait SignMsg {
    fn sign_msg(&self, message: &[u8]) -> Result<Vec<u8>, aws_lc_rs::error::Unspecified>;
}

impl SignMsg for PqdsaKeyPair {
    fn sign_msg(&self, message: &[u8]) -> Result<Vec<u8>, aws_lc_rs::error::Unspecified> {
        let mut signature = vec![0; tm_keys::SIGNATURE_LEN];
        let len = self.sign(message, &mut signature)?;
        signature.truncate(len);
        Ok(signature)
    }
}

fn digest_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA384);
    let mut file = fs::File::open(path)?;
    let mut chunk = [0; 64 * 1024];
    loop {
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        hash.update(&chunk[..count]);
    }
    Ok(hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[test]
fn native_run_accepts_one_config_and_preserves_refusal_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = Scratch::new()?;
    let bin = scratch.entitled_cli()?;
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .map_err(|_| "test evidence signer unavailable")?;
    let key = pair
        .to_pkcs8v1()
        .map_err(|_| "could not serialize test evidence signer")?;
    let trusted = pair.public_key().as_ref();
    fs::write(scratch.0.join("witness-key.der"), key.as_ref())?;
    let evidence = scratch.0.join("observations");
    DirBuilder::new().mode(0o700).create(&evidence)?;
    for name in ["boot-trust.toml", "app-trust.toml", "fixture.boot"] {
        fs::copy(fixture.join(name), scratch.0.join(name))?;
    }
    let expected = fs::read_to_string(fixture.join("expected-app.digest"))?;
    let config = scratch.0.join("run.toml");
    let wire = format!(
        r#"expected_application = "{}"
app_trust = "app-trust.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_bundle = "fixture.boot"
boot_trust = "boot-trust.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 128
evidence = "observations"
evidence_key = "witness-key.der"
"#,
        expected.trim(),
    );
    fs::write(&config, &wire)?;

    let doctor = tinymachine(&bin)
        .arg("doctor")
        .current_dir(&evidence)
        .output()?;
    assert!(doctor.status.success(), "{doctor:?}");
    let text = std::str::from_utf8(&doctor.stdout)?;
    assert!(text.contains("PASS  Entitlement   com.apple.security.hypervisor"));
    assert!(text.contains("3 passed, 0 skipped, 0 failed (no VM launched)"));
    let doctor = tinymachine(&bin)
        .args(["doctor", "--backend", "hvf", "--json"])
        .current_dir(&evidence)
        .output()?;
    assert!(doctor.status.success(), "{doctor:?}");
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout)?;
    assert_eq!(report["status"], "ready");
    assert_eq!(report["backend"], "hvf");
    assert!(fs::read_dir(&evidence)?.next().is_none());

    let accepted = run(&bin, &config, &fixture.join("fixture.tinymachine"), false)?;
    assert!(accepted.status.success(), "{accepted:?}");
    // Given nothing, the app prints nothing; the receipt is named on stderr.
    assert!(accepted.stdout.is_empty(), "{accepted:?}");
    let attempt = std::str::from_utf8(&accepted.stderr)?
        .lines()
        .find_map(|line| line.strip_prefix("VM stopped; execution receipt: "))
        .and_then(|receipt| Path::new(receipt).ancestors().nth(2)?.file_name()?.to_str())
        .ok_or("no successful attempt")?;
    let journal = evidence.join(attempt).join("audit");
    let anchor = verify_checkpoint(&fs::read(journal.join("initial.root"))?, trusted)?;
    let receipt = verify_receipt(
        &fs::read(journal.join("execution.receipt"))?,
        trusted,
        Some(&anchor),
    )?;
    assert_eq!(receipt.outcome(), Outcome::ConfirmedStop);
    let key_path = scratch.0.join("inspect.public");
    fs::write(&key_path, trusted)?;
    let inspect = |id: &str, json: bool| {
        let mut command = tinymachine(&bin);
        command
            .args(["machine", "inspect", id, "--evidence-root"])
            .arg(&evidence)
            .arg("--trust")
            .arg(&key_path);
        if json {
            command.arg("--json");
        }
        command.output()
    };
    let inspected = inspect(attempt, false)?;
    assert!(inspected.status.success(), "{inspected:?}");
    assert!(std::str::from_utf8(&inspected.stdout)?.contains("ConfirmedStop"));
    let inspected = inspect(attempt, true)?;
    assert!(inspected.status.success(), "{inspected:?}");
    let view: serde_json::Value = serde_json::from_slice(&inspected.stdout)?;
    assert_eq!(view["outcome"]["kind"], "confirmed_stop");
    assert_eq!(view["attempt_id"], attempt);
    assert_eq!(
        view["records"].as_array().ok_or("missing records")?.len(),
        receipt.events().len()
    );

    let trace = std::str::from_utf8(&accepted.stderr)?;
    for phase in [
        "launch.resolve_config",
        "launch.verify_application",
        "launch.verify_boot_bundle",
        "launch.preflight",
        "launch.admit",
        "launch.start",
        "launch.wait_ready",
        "launch.stop",
    ] {
        assert!(trace.contains(phase), "missing {phase} span");
    }
    assert!(trace.contains("operation timing"));
    assert!(!trace.contains("witness-key.der"));

    let other = run(&bin, &config, &fixture.join("other.tinymachine"), false)?;
    let refused = std::str::from_utf8(&other.stderr)?;
    assert!(
        !other.status.success() && other.stdout.is_empty(),
        "{other:?}"
    );
    assert!(refused.contains("application digest does not match owner pin"));
    let mut found = false;
    for path in fs::read_dir(&evidence)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
    {
        if path.is_dir() && path.file_name().and_then(|id| id.to_str()) != Some(attempt) {
            let receipt = verify_receipt(
                &fs::read(path.join("audit/execution.receipt"))?,
                trusted,
                None,
            )?;
            // The accepted run also recorded the call it served.
            if matches!(receipt.outcome(), Outcome::Mailbox(_)) {
                continue;
            }
            assert_eq!(
                receipt.outcome(),
                Outcome::Refused(Reason::ApplicationDigestMismatch)
            );
            assert_eq!(receipt.machine(), None);
            found = true;
        }
    }
    assert!(found, "no signed refusal");

    let unentitled = run(
        Path::new(env!("CARGO_BIN_EXE_tinymachine")),
        &config,
        &fixture.join("fixture.tinymachine"),
        true,
    )?;
    assert_eq!(unentitled.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&unentitled.stdout)?;
    let attempt_id = report["attempt_id"]
        .as_str()
        .ok_or("missing refusal attempt")?;
    let receipt = verify_receipt(
        &fs::read(evidence.join(attempt_id).join("audit/execution.receipt"))?,
        trusted,
        None,
    )?;
    assert_eq!(
        receipt.outcome(),
        Outcome::Refused(Reason::BackendPreflight)
    );
    assert_eq!(receipt.machine(), None);
    let inspected = inspect(attempt_id, true)?;
    assert!(inspected.status.success(), "{inspected:?}");
    let view: serde_json::Value = serde_json::from_slice(&inspected.stdout)?;
    assert_eq!(view["outcome"]["kind"], "refused");
    assert_eq!(view["outcome"]["reason"], "backend_preflight");

    fs::write(
        &config,
        wire.replace("max_memory_mib = 128", "max_memory_mib = 64"),
    )?;
    let capped = run(&bin, &config, &fixture.join("fixture.tinymachine"), false)?;
    assert!(
        !capped.status.success() && capped.stdout.is_empty(),
        "{capped:?}"
    );
    assert!(std::str::from_utf8(&capped.stderr)?.contains("ResourceCeiling"));

    fs::write(&config, &wire)?;
    let verifier = scratch.0.join("offline-verifier");
    fs::create_dir(&verifier)?;
    fs::write(verifier.join("authority.public"), trusted)?;
    for (app, success, status, expected) in [
        (
            "fixture.tinymachine",
            true,
            "confirmed_stop",
            Outcome::ConfirmedStop,
        ),
        (
            "other.tinymachine",
            false,
            "refused",
            Outcome::Refused(Reason::ApplicationDigestMismatch),
        ),
    ] {
        let output = run(&bin, &config, &fixture.join(app), true)?;
        assert_eq!(output.status.success(), success, "{output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(json["status"], status);
        let path = json["execution_receipt"]
            .as_str()
            .ok_or("JSON result omitted receipt path")?;
        let path = Path::new(path);
        let journal = path.parent().ok_or("receipt has no journal directory")?;
        fs::copy(path, verifier.join("execution.receipt"))?;
        fs::copy(journal.join("initial.root"), verifier.join("initial.root"))?;
        let verified = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", "(version 1)(allow default)(deny network*)"])
            .arg(env!("CARGO_BIN_EXE_tinymachine"))
            .args([
                "audit",
                "verify",
                "--trust-key",
                "authority.public",
                "--prior-checkpoint",
                "initial.root",
                "--show-log",
                "execution.receipt",
                "--json",
            ])
            .current_dir(&verifier)
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .output()?;
        assert!(verified.status.success(), "{verified:?}");
        let offline: serde_json::Value = serde_json::from_slice(&verified.stdout)?;
        assert_eq!(offline["status"], "verified");
        assert_eq!(offline["attempt_id"], json["attempt_id"]);
        assert_eq!(offline["outcome"], serde_json::to_value(expected)?);
        let records = offline["records"]
            .as_array()
            .ok_or("verified log omitted")?;
        assert_eq!(offline["record_count"].as_u64(), Some(records.len() as u64));
        if !success {
            assert_eq!(json["reason"], "application_digest_mismatch");
        }
    }
    Ok(())
}

fn install_candidate(candidate: &Path, root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let trust = std::env::var_os("TM_DEV_INSTALL_TRUST_KEY")
        .ok_or("development install requires an independently provisioned public key")?;
    let prefix = root.join("bin");
    fs::create_dir(&prefix)?;
    let installed = prefix.join("tinymachine");
    let copy = Command::new("/usr/bin/install")
        .args(["-m", "0755"])
        .arg(candidate)
        .arg(&installed)
        .output()?;
    assert!(copy.status.success(), "{copy:?}");
    for verified in [
        Command::new("/usr/bin/openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(trust)
            .arg("-signature")
            .arg(candidate.with_extension("sig"))
            .arg(&installed)
            .output()?,
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&installed)
            .output()?,
    ] {
        assert!(verified.status.success(), "{verified:?}");
    }
    Ok(installed)
}

#[test]
fn native_installed_run_uses_only_the_embedded_pinned_base()
-> Result<(), Box<dyn std::error::Error>> {
    let candidate = std::env::var_os("TM_DEV_INSTALL_CANDIDATE");
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        if candidate.is_some() {
            return Err("development install requires the signed cold fixture".into());
        }
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = Scratch::new()?;
    let bin = match candidate.as_deref() {
        Some(path) => install_candidate(Path::new(path), &scratch.0)?,
        None => scratch.entitled_cli()?,
    };
    let profile = scratch.0.join("config/tinymachines");
    let refusal_home = scratch.0.join("refusals");
    let first_run_home = scratch.0.join("first-run");
    fs::create_dir(&refusal_home)?;
    fs::create_dir(&first_run_home)?;
    let doctor = tinymachine(&bin)
        .args(["doctor", "--json"])
        .current_dir(&scratch.0)
        .env("HOME", &first_run_home)
        .env("XDG_CONFIG_HOME", scratch.0.join("config"))
        .output()?;
    assert!(doctor.status.success(), "{doctor:?}");
    let readiness: serde_json::Value = serde_json::from_slice(&doctor.stdout)?;
    assert_eq!(readiness["status"], "ready");
    assert_eq!(readiness["backend"], "hvf");
    assert!(!scratch.0.join("config").exists());
    assert!(fs::read_dir(&first_run_home)?.next().is_none());
    let state = profile.join("state");
    fs::copy(
        fixture.join("fixture.tinymachine"),
        scratch.0.join("hello.tinymachine"),
    )?;
    let run = |archive: &str, home: &Path| {
        let mut command = tinymachine(&bin);
        command
            .args(["machine", "run", archive, "--json"])
            .current_dir(&scratch.0)
            .env_clear()
            .env("HOME", home)
            .env("RUST_LOG", "debug")
            .env("XDG_CONFIG_HOME", scratch.0.join("config"));
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile);
        }
        command.output()
    };
    let refused = |archive, message: &str| -> Result<(), Box<dyn std::error::Error>> {
        let output = run(archive, &refusal_home)?;
        assert!(!output.status.success(), "{output:?}");
        assert!(
            std::str::from_utf8(&output.stdout)?.contains(message),
            "{output:?}"
        );
        Ok(())
    };
    // The archive's working directory cannot accidentally supply installed authority.
    fs::copy(
        fixture.join("run.example.toml"),
        scratch.0.join("installed.toml"),
    )?;
    refused("./hello.tinymachine", "signed no application")?;
    assert!(!state.exists());
    fs::create_dir_all(&profile)?;
    for trust in ["app-trust.toml", "boot-trust.toml"] {
        fs::copy(fixture.join(trust), profile.join(trust))?;
    }
    let expected_app = fs::read_to_string(fixture.join("expected-app.digest"))?;
    let base = fs::read(fixture.join("fixture.boot"))?;
    let digest = tm_client::boot_digest(&base)?;
    let config = profile.join("installed.toml");
    let pinned = format!(
        r#"
expected_application = "{}"
expected_boot_bundle = "{digest}"
max_vcpus = 1
max_memory_mib = 128

[app]
trust = "app-trust.toml"
publisher = "fixture"
minimum_generation = 1

[base]
trust = "boot-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1
"#,
        expected_app.trim()
    );
    fs::write(&config, &pinned)?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o666))?;
    refused("./hello.tinymachine", "not writable by other users")?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    refused("./hello.tinymachine", "application_unverified")?;

    let application = fs::read(fixture.join("fixture.tinymachine"))?;
    let machine = tm_runtime::machine::MachineMembers {
        application: &application,
        boot_base: &base,
    }
    .encode()?;
    fs::write(scratch.0.join("embedded.tinymachine"), machine)?;
    fs::write(&config, &pinned)?;
    let embedded_home = scratch.0.join("embedded-home");
    fs::create_dir(&embedded_home)?;
    let booted = run("./embedded.tinymachine", &embedded_home)?;
    assert!(booted.status.success(), "{booted:?}");
    let result: serde_json::Value = serde_json::from_slice(&booted.stdout)?;
    assert_eq!(result["status"], "confirmed_stop");
    assert_eq!(result["exit_status"], 0);
    let public = fs::read(state.join("keys/evidence.public"))?;
    let receipt = result["execution_receipt"]
        .as_str()
        .ok_or("missing receipt")?;
    assert_eq!(
        verify_receipt(&fs::read(receipt)?, &public, None)?.outcome(),
        Outcome::ConfirmedStop
    );
    assert!(fs::read_dir(&embedded_home)?.next().is_none());
    let wrong_pin = PackageDigest::of(b"wrong installed boot pin");
    fs::write(
        &config,
        pinned.replace(
            &format!("expected_boot_bundle = \"{digest}\""),
            &format!("expected_boot_bundle = \"{wrong_pin}\""),
        ),
    )?;
    let mismatch = run("./embedded.tinymachine", &embedded_home)?;
    assert!(!mismatch.status.success(), "{mismatch:?}");
    let refusal: serde_json::Value = serde_json::from_slice(&mismatch.stdout)?;
    assert_eq!(refusal["reason"], "boot_bundle_digest_mismatch");
    assert!(
        Path::new(
            refusal["execution_receipt"]
                .as_str()
                .ok_or("missing receipt path")?
        )
        .is_file()
    );
    assert!(fs::read_dir(&embedded_home)?.next().is_none());
    fs::write(
        &config,
        format!("{pinned}\n[download]\nurl = \"https://localhost/base.boot\"\n"),
    )?;
    refused(
        "./embedded.tinymachine",
        "invalid installed launch configuration",
    )?;
    Ok(())
}

#[test]
fn native_build_verifies_the_builder_and_publishes_one_signed_archive()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_NIX_BUILD_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    let project = scratch.0.join("project");
    let scaffolded = tinymachine(&cli)
        .arg("init")
        .arg(&project)
        .arg("--json")
        .output()?;
    assert!(scaffolded.status.success(), "{scaffolded:?}");
    let initialized: serde_json::Value = serde_json::from_slice(&scaffolded.stdout)?;
    assert_eq!(initialized["status"], "created");
    let entrypoint = project.join("app.c");
    // The starter speaks the mailbox; this test boots the cold ABI.
    let edited = "int main(void)\n{\n    return sizeof(void *) == 8 ? 0 : 1;\n}\n";
    fs::write(&entrypoint, edited)?;
    let manifest = project.join("tinymachine.toml");
    let default = fs::read_to_string(&manifest)?;
    let config = fixture.join("owner-build.toml");
    let run = |app: &Path, config: &Path, json| {
        let mut command = tinymachine(&cli);
        command
            .arg("build")
            .arg(&project)
            .arg("--config")
            .arg(config)
            .arg("--output")
            .arg(app);
        if json {
            command.arg("--json");
        }
        command.output()
    };
    let app = scratch.0.join("default.tinymachine");
    let built = run(&app, &config, true)?;
    assert!(built.status.success(), "{built:?}");
    let report: serde_json::Value = serde_json::from_slice(&built.stdout)?;
    assert_eq!(report["status"], "built");
    assert_eq!(report["builder"], "nix");
    assert_eq!(report["input_base"], report["base"]);
    assert_eq!(
        report["source"],
        format!("sha384:{}", PackageDigest::of(edited.as_bytes()))
    );
    let archive = fs::read(&app)?;
    let default_members = tm_runtime::machine::MachineMembers::read(&archive)?;
    assert_eq!(
        report["application"],
        format!("sha384:{}", PackageDigest::of(default_members.application))
    );
    assert_eq!(
        report["machine"],
        format!("sha384:{}", PackageDigest::of(&archive))
    );
    assert_eq!(
        report["base"],
        format!(
            "sha384:{}",
            tm_client::boot_digest(&fs::read(fixture.join("fixture.boot"))?)?
        )
    );
    fs::write(
        &manifest,
        default.replace("[source]\n", "[source]\nbuilder = 'nix'\n"),
    )?;
    let explicit_path = scratch.0.join("explicit.tinymachine");
    let home = scratch.0.join("builder-home");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&home)?;
    let mut profile = fs::read_to_string(&config)?;
    for name in [
        "fixture.boot",
        "app.der",
        "boot-trust.toml",
        "builder.toml",
        "builder.sig",
        "Image",
        "builder-probe.cpio",
        "builder-rootfs.ext4",
        "nix-inputs.lock",
        "builder-trust.toml",
    ] {
        let path = fixture.join(name).canonicalize()?;
        let value = toml::Value::String(path.to_str().ok_or("fixture path encoding")?.into());
        profile = profile.replace(&format!("\"{name}\""), &value.to_string());
    }
    let profile_path = home.join("owner-build.toml");
    fs::write(&profile_path, profile)?;
    let explicit = tinymachine(&cli)
        .env("TINYMACHINES_HOME", &home)
        .arg("build")
        .arg(&project)
        .arg("--output")
        .arg(&explicit_path)
        .output()?;
    assert!(explicit.status.success(), "{explicit:?}");
    assert!(std::str::from_utf8(&explicit.stdout)?.contains("using nix"));
    let machine = fs::read(&explicit_path)?;
    let members = tm_runtime::machine::MachineMembers::read(&machine)?;
    assert_eq!(members.boot_base, fs::read(fixture.join("fixture.boot"))?);
    assert!(!members.application.is_empty());
    let key = fs::read(fixture.join("app.der"))?;
    let signer = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &key)
        .map_err(|_| "fixture application signer")?;
    let trust = scratch.0.join("inspect-trust.toml");
    witness_trust(&trust, "fixture", signer.public_key().as_ref())?;
    let inspected = tinymachine(&cli)
        .args([
            "package",
            "inspect",
            "--json",
            "--publisher",
            "fixture",
            "--arch",
            "aarch64",
            "--abi",
            "linux-mailbox-v1",
            "--minimum-generation",
            "1",
            "--trust",
        ])
        .arg(&trust)
        .arg(&explicit_path)
        .output()?;
    assert!(inspected.status.success(), "{inspected:?}");
    let inventory: serde_json::Value = serde_json::from_slice(&inspected.stdout)?;
    assert_eq!(
        inventory["digest"],
        format!("sha384:{}", PackageDigest::of(members.application))
    );
    assert_eq!(inventory["boot_bundle_verified"], false);
    let config_home = home.clone();
    fs::copy(&trust, config_home.join("app-trust.toml"))?;
    fs::copy(
        fixture.join("boot-trust.toml"),
        config_home.join("base-trust.toml"),
    )?;
    fs::write(
        config_home.join("installed.toml"),
        format!(
            "expected_application = '{}'\nexpected_boot_bundle = '{}'\nmax_vcpus = 1\nmax_memory_mib = 128\n\
         [app]\ntrust = 'app-trust.toml'\npublisher = 'fixture'\nminimum_generation = 1\n\
         [base]\ntrust = 'base-trust.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n",
            PackageDigest::of(members.application),
            tm_client::boot_digest(members.boot_base)?,
        ),
    )?;
    let booted = tinymachine(&cli)
        .env("TINYMACHINES_HOME", &home)
        .args(["machine", "run"])
        .arg(&explicit_path)
        .arg("--json")
        .output()?;
    assert!(booted.status.success(), "{booted:?}");
    let stopped: serde_json::Value = serde_json::from_slice(&booted.stdout)?;
    let receipt = stopped["execution_receipt"]
        .as_str()
        .ok_or("missing stop receipt")?;
    let public = fs::read(home.join("state/keys/evidence.public"))?;
    let verified = verify_receipt(&fs::read(receipt)?, &public, None)?;
    assert_eq!(verified.outcome(), Outcome::ConfirmedStop);
    eprintln!(
        "scaffold machine sha384:{}; confirmed stop attempt {}",
        PackageDigest::of(&machine),
        verified.attempt_id()
    );
    fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o666))?;
    let unsafe_profile = tinymachine(&cli)
        .env("TINYMACHINES_HOME", &home)
        .arg("build")
        .arg(&project)
        .arg("--output")
        .arg(scratch.0.join("unsafe.tinymachine"))
        .output()?;
    assert!(!unsafe_profile.status.success());
    assert!(std::str::from_utf8(&unsafe_profile.stderr)?.contains("not writable by other users"));
    assert!(!scratch.0.join("unsafe.tinymachine").exists());
    let collision = run(&app, &config, true)?;
    assert!(!collision.status.success(), "{collision:?}");
    assert_eq!(fs::read(&app)?, archive);
    fs::write(
        &manifest,
        default.replace("[source]\n", "[source]\nbuilder = 'buildroot'\n"),
    )?;
    let refused_path = scratch.0.join("refused.tinymachine");
    let refused = run(&refused_path, &config, true)?;
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!refused_path.exists());
    assert!(std::str::from_utf8(&refused.stdout)?.contains("selected builder is unavailable"));

    fs::write(&manifest, default.replace("/bin/app", "/bin/not-supported"))?;
    let wrong_entry = run(&refused_path, &config, true)?;
    assert!(!wrong_entry.status.success());
    assert!(std::str::from_utf8(&wrong_entry.stdout)?.contains("expected a managed project"));
    fs::write(&manifest, &default)?;
    let missing_config = run(&refused_path, &scratch.0.join("missing-build.toml"), true)?;
    assert!(!missing_config.status.success());
    fs::write(
        project.join("app.c"),
        b"#error intentionally invalid C fixture\n",
    )?;
    let failed_build = run(&refused_path, &config, true)?;
    assert!(!failed_build.status.success(), "{failed_build:?}");
    assert!(
        std::str::from_utf8(&failed_build.stdout)?.contains("builder exchange or teardown failed")
    );
    assert!(!refused_path.exists());
    Ok(())
}

#[test]
fn native_pack_contribution_returns_one_mailbox_reply() -> Result<(), Box<dyn std::error::Error>> {
    let (Some(builder), Some(mailbox)) = (
        native_input("TM_NIX_BUILD_FIXTURE_DIR"),
        native_input("TM_SLICE5_MAILBOX_PROBE_DIR"),
    ) else {
        return Ok(());
    };
    let builder = PathBuf::from(builder);
    let mailbox = PathBuf::from(mailbox);
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    let project = scratch.0.join("project");
    fs::create_dir(&project)?;
    fs::write(project.join("app.c"), include_bytes!("support/pack-list.c"))?;
    fs::write(
        project.join("tinymachine.toml"),
        "entrypoint = '/bin/app'\n[source]\nproject = '.'\n[resources]\nmemory_mib = 96\n",
    )?;
    let (boot_key, _) = witness_key(&scratch.0, "base", "boot-fixture")?;
    let (custom_key, _) = witness_key(&scratch.0, "custom-base", "boot-fixture")?;
    let (pack_key, pack_id) = witness_key(&scratch.0, "pack", "tools-fixture")?;
    let (_, evidence_public) = witness_key(&scratch.0, "evidence", "evidence-fixture")?;
    let app_key = fs::read(builder.join("app.der"))?;
    let app_pair =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &app_key).map_err(|_| "fixture app key")?;
    witness_trust(
        &scratch.0.join("app.toml"),
        "fixture",
        app_pair.public_key().as_ref(),
    )?;
    let base = tm_runtime::boot::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(mailbox.join("Image"))?,
        &fs::read(mailbox.join("initramfs.cpio"))?,
        PackageDigest::of(&fs::read(mailbox.join("boot.provenance"))?),
        &boot_key,
    )?;
    fs::write(scratch.0.join("parent.boot"), &base)?;
    let custom_base = tm_runtime::boot::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(mailbox.join("Image"))?,
        &fs::read(mailbox.join("initramfs.cpio"))?,
        PackageDigest::of(b"independent custom parent fixture"),
        &custom_key,
    )?;
    fs::write(scratch.0.join("custom.boot"), &custom_base)?;
    let contribution = pack_contribution("opt/tinymachine/pack-witness.txt");
    let public_key: String = pack_id.iter().map(|byte| format!("{byte:02x}")).collect();
    let manifest = format!(
        "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = 'tools'\n\
         contribution_len = {}\ncontribution_digest = '{}'\n\
         public_key = '{public_key}'\n[publisher]\nname = 'tools-fixture'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n\
         [resources]\ndefault_memory_mib = 80\nminimum_memory_mib = 112\n\
         [mailbox]\ninput = 'empty'\nreply = 'utf8'\n",
        contribution.len(),
        PackageDigest::of(&contribution),
        PackageDigest::of(&pack_id),
    );
    let pair =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &pack_key).map_err(|_| "pack signer")?;
    let signature = pair
        .sign_msg(&[b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat())
        .map_err(|_| "pack signature")?;
    let pack = |signature: &[u8]| {
        tm_package::pack::PackMembers {
            evidence: tm_package::pack::PackEvidence {
                manifest: manifest.as_bytes(),
                signature,
            },
            contribution: &contribution,
        }
        .encode()
    };
    let original_pack = pack(signature.as_ref())?;
    let builder_config = builder_tables(&builder)?;
    fs::write(scratch.0.join("app.der"), app_key)?;
    let build = format!(
        "workload_base = 'parent.boot'\nworkload_base_pin = '{}'\napp_signing_key = 'app.der'\n\
         boot_signing_key = 'base.der'\n\
         [workload_base_trust]\nsnapshot = 'base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
         [prepared_base_trust]\nsnapshot = 'base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
         [pack_sources.tools]\narchive = 'tools.tinypack'\narchive_pin = '{}'\n\
         [pack_sources.tools.trust]\nsnapshot = 'pack.toml'\npublisher = 'tools-fixture'\nminimum_generation = 1\n{}",
        tm_client::boot_digest(&base)?,
        PackageDigest::of(&original_pack),
        builder_config,
    );
    let build_config = scratch.0.join("build.toml");
    fs::write(&build_config, &build)?;
    let project_file = project.join("tinymachine.toml");
    let authored = fs::read_to_string(&project_file)?;
    fs::write(&project_file, format!("packs = ['tools']\n{authored}"))?;
    let machine = scratch.0.join("packed.tinymachine");
    let build_cli = |memory: Option<&str>, base: Option<&str>, packs: &[&str]| {
        let mut command = tinymachine(&cli);
        command
            .args(["build", "--json", "--config"])
            .arg(&build_config)
            .arg("--output")
            .arg(&machine)
            .arg(&project);
        if let Some(memory) = memory {
            command.args(["--memory-mib", memory]);
        }
        if let Some(base) = base {
            command.args(["--base", base]);
        }
        for pack in packs {
            command.args(["--pack", pack]);
        }
        command.output()
    };
    let tampered = pack(&[0; tm_keys::SIGNATURE_LEN])?;
    fs::write(scratch.0.join("tools.tinypack"), &original_pack)?;
    fs::write(
        &build_config,
        build.replace(
            &PackageDigest::of(&original_pack).to_string(),
            &"0".repeat(96),
        ),
    )?;
    let wrong_pin = build_cli(None, None, &[])?;
    assert!(
        !wrong_pin.status.success() && !machine.exists(),
        "{wrong_pin:?}"
    );
    assert!(std::str::from_utf8(&wrong_pin.stdout)?.contains("builder artifact digest mismatch"));
    fs::write(scratch.0.join("tools.tinypack"), &tampered)?;
    fs::write(
        &build_config,
        build.replace(
            &PackageDigest::of(&original_pack).to_string(),
            &PackageDigest::of(&tampered).to_string(),
        ),
    )?;
    let refused = tm_client::Client::local()
        .build(&project, &build_config, &cli)
        .expect_err("tampered pack must refuse before the builder starts");
    assert_eq!(refused.to_string(), "invalid package signature");
    let refusal = build_cli(None, None, &[])?;
    assert!(
        !refusal.status.success() && !machine.exists(),
        "{refusal:?}"
    );
    assert!(std::str::from_utf8(&refusal.stdout)?.contains("invalid package signature"));
    fs::write(scratch.0.join("tools.tinypack"), &original_pack)?;
    fs::write(&build_config, &build)?;
    let collision = build_cli(None, None, &["tools", "tools"])?;
    assert!(
        !collision.status.success() && !machine.exists(),
        "{collision:?}"
    );
    assert!(std::str::from_utf8(&collision.stdout)?.contains("rootfs contributions collide"));

    let (other_key, other_id) = witness_key(&scratch.0, "other-pack", "other-fixture")?;
    let other_contribution = pack_contribution("opt/tinymachine/pack-second.txt");
    let other_manifest = manifest
        .replace("tools-fixture", "other-fixture")
        .replace("name = 'tools'", "name = 'other'")
        .replace("default_memory_mib = 80", "default_memory_mib = 88")
        .replace("minimum_memory_mib = 112", "minimum_memory_mib = 128")
        .replace(
            &PackageDigest::of(&pack_id).to_string(),
            &PackageDigest::of(&other_id).to_string(),
        )
        .replace(&hex(&pack_id), &hex(&other_id))
        .replace(
            &format!("contribution_len = {}", contribution.len()),
            &format!("contribution_len = {}", other_contribution.len()),
        )
        .replace(
            &PackageDigest::of(&contribution).to_string(),
            &PackageDigest::of(&other_contribution).to_string(),
        );
    let other_pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &other_key)
        .map_err(|_| "fixture second signer")?;
    let other_signature = other_pair
        .sign_msg(
            &[
                b"tinymachines/pack/manifest/v1\0",
                other_manifest.as_bytes(),
            ]
            .concat(),
        )
        .map_err(|_| "fixture second signature")?;
    let other_pack = tm_package::pack::PackMembers {
        evidence: tm_package::pack::PackEvidence {
            manifest: other_manifest.as_bytes(),
            signature: other_signature.as_ref(),
        },
        contribution: &other_contribution,
    }
    .encode()?;
    fs::write(scratch.0.join("other.tinypack"), &other_pack)?;
    let build_two = format!(
        "{build}\n[pack_sources.other]\narchive = 'other.tinypack'\narchive_pin = '{}'\n\
         [pack_sources.other.trust]\nsnapshot = 'other-pack.toml'\npublisher = 'other-fixture'\nminimum_generation = 1\n\
         [custom_bases.custom]\narchive = 'custom.boot'\npin = '{}'\n\
         [custom_bases.custom.trust]\nsnapshot = 'custom-base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n",
        PackageDigest::of(&other_pack),
        tm_client::boot_digest(&custom_base)?,
    );
    fs::write(&build_config, &build_two)?;
    fs::write(
        &project_file,
        format!("base = 'custom'\npacks = ['tools', 'other']\n{authored}"),
    )?;
    let too_small = build_cli(Some("120"), None, &[])?;
    assert!(
        !too_small.status.success() && !machine.exists(),
        "{too_small:?}"
    );
    assert!(std::str::from_utf8(&too_small.stdout)?.contains("signed pack minimum"));
    let unavailable = tm_client::Client::local()
        .build_with(
            &project,
            &build_config,
            &cli,
            tm_client::BuildOverrides {
                base: Some("missing"),
                ..Default::default()
            },
        )
        .expect_err("unknown CLI selection must not fall back to the authored custom base");
    assert!(matches!(
        unavailable,
        tm_client::BuildEvidenceError::BaseUnavailable
    ));
    fs::write(
        &build_config,
        build_two.replace(
            &tm_client::boot_digest(&custom_base)?.to_string(),
            &"0".repeat(96),
        ),
    )?;
    let invalid = build_cli(Some("128"), None, &[])?;
    assert!(
        !invalid.status.success() && !machine.exists(),
        "{invalid:?}"
    );
    assert!(std::str::from_utf8(&invalid.stdout)?.contains("artifact digest mismatch"));
    fs::write(&build_config, build_two)?;
    fs::write(
        &project_file,
        format!("base = 'missing'\npacks = ['missing']\n{authored}"),
    )?;
    let missing_pack = build_cli(Some("128"), Some("custom"), &["other", "missing"])?;
    assert!(
        !missing_pack.status.success() && !machine.exists(),
        "{missing_pack:?}"
    );
    assert!(
        std::str::from_utf8(&missing_pack.stdout)?
            .contains("selected pack is unavailable; no fallback")
    );
    let built = build_cli(Some("128"), Some("custom"), &["tools", "other"])?;
    assert!(built.status.success(), "{built:?}");
    let archive = fs::read(&machine)?;
    let members = tm_runtime::machine::MachineMembers::read(&archive)?;
    let report: serde_json::Value = serde_json::from_slice(&built.stdout)?;
    assert_eq!(report["memory_mib"], 128);
    assert_eq!(
        report["input_base"],
        format!("sha384:{}", tm_client::boot_digest(&custom_base)?)
    );
    assert_eq!(
        report["application"],
        format!("sha384:{}", PackageDigest::of(members.application))
    );
    assert_eq!(
        report["base"],
        format!("sha384:{}", tm_client::boot_digest(members.boot_base)?)
    );
    assert_ne!(members.boot_base, base);
    DirBuilder::new()
        .mode(0o700)
        .create(scratch.0.join("evidence"))?;
    let run_config = format!(
        "expected_application = '{}'\nexpected_boot_bundle = '{}'\n\
         app_trust = 'app.toml'\napp_publisher = 'fixture'\napp_minimum_generation = 1\n\
         boot_trust = 'base.toml'\nboot_publisher = 'boot-fixture'\nboot_minimum_generation = 1\n\
         max_vcpus = 1\nmax_memory_mib = 128\nevidence = 'evidence'\nevidence_key = 'evidence.der'\n\
         [[packs]]\ntrust = 'pack.toml'\npublisher = 'tools-fixture'\nminimum_generation = 1\n\
         [[packs]]\ntrust = 'other-pack.toml'\npublisher = 'other-fixture'\nminimum_generation = 1\n",
        PackageDigest::of(members.application),
        tm_client::boot_digest(members.boot_base)?,
    );
    fs::write(
        scratch.0.join("run.toml"),
        run_config.replace("max_memory_mib = 128", "max_memory_mib = 64"),
    )?;
    fs::write(scratch.0.join("input"), [])?;
    let home = scratch.0.join("owner-home");
    let run = |args: &[&str]| {
        tinymachine(&cli)
            .env("TINYMACHINES_HOME", &home)
            .current_dir(&scratch.0)
            .args(args)
            .output()
    };
    let denied = run(&[
        "machine",
        "run",
        "packed.tinymachine",
        "--input",
        "input",
        "--json",
        "--config",
        "run.toml",
    ])?;
    assert!(!denied.status.success(), "{denied:?}");
    let denied_json: serde_json::Value = serde_json::from_slice(&denied.stdout)?;
    assert_eq!(denied_json["reason"], "resource_ceiling");
    let denied_receipt = denied_json["execution_receipt"]
        .as_str()
        .ok_or("missing refusal receipt")?;
    assert_eq!(
        verify_receipt(
            &fs::read(scratch.0.join(denied_receipt))?,
            &evidence_public,
            None
        )?
        .outcome(),
        Outcome::Refused(Reason::ResourceCeiling)
    );
    // Signing its input leaves the caller a key, and nothing that trusts anyone.
    assert!(home.join("state/keys/client.pkcs8").exists());
    assert!(!home.join("installed.toml").exists());
    let installed = home.clone();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&installed)?;
    for file in ["app.toml", "base.toml", "pack.toml", "other-pack.toml"] {
        fs::copy(scratch.0.join(file), installed.join(file))?;
    }
    fs::write(
        installed.join("installed.toml"),
        format!(
            "expected_application = '{}'\nexpected_boot_bundle = '{}'\nmax_vcpus = 1\nmax_memory_mib = 128\n\
         [app]\ntrust = 'app.toml'\npublisher = 'fixture'\nminimum_generation = 1\n\
         [base]\ntrust = 'base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n\
         [[packs]]\ntrust = 'pack.toml'\npublisher = 'tools-fixture'\nminimum_generation = 1\n\
         [[packs]]\ntrust = 'other-pack.toml'\npublisher = 'other-fixture'\nminimum_generation = 1\n",
            PackageDigest::of(members.application),
            tm_client::boot_digest(members.boot_base)?
        ),
    )?;
    // `run` is for programs that declare no typed reply: refused before dispatch.
    let typed = run(&[
        "machine",
        "run",
        "packed.tinymachine",
        "--input",
        "input",
        "--json",
    ])?;
    assert!(!typed.status.success(), "{typed:?}");
    assert!(
        String::from_utf8_lossy(&typed.stdout).contains("run --detach"),
        "{typed:?}"
    );

    let json = |args: &[&str]| -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        let output = run(args)?;
        assert!(output.status.success(), "{args:?}: {output:?}");
        Ok(std::str::from_utf8(&output.stdout)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?)
    };
    let started = json(&["--json", "machine", "run", "--detach", "packed.tinymachine"])?;
    let id = started[0]["run_id"].as_str().ok_or("run ID")?.to_owned();
    let called = json(&[
        "--json", "machine", "call", &id, "--input", "input", "--stream",
    ])?;
    let reply = called.last().ok_or("missing call result")?;
    assert_eq!(reply["reply"], "pack-witness.txt\npack-second.txt\n");
    assert_eq!(reply["status"], "replied");
    assert_eq!(reply["output_complete"], true);
    for (source, text) in [
        ("stdout", "pack listing complete\n"),
        ("stderr", "pack listing diagnostic\n"),
    ] {
        let observed: String = called
            .iter()
            .filter(|event| event["source"] == source)
            .filter_map(|event| event["text"].as_str())
            .collect();
        assert_eq!(observed, text);
    }
    let stopped = json(&["--json", "machine", "stop", &id])?;
    let receipt = stopped[0]["execution_receipt"]
        .as_str()
        .ok_or("missing stop receipt")?;
    let installed_public = fs::read(home.join("state/keys/evidence.public"))?;
    let verified = verify_receipt(&fs::read(receipt)?, &installed_public, None)?;
    assert_eq!(verified.outcome(), Outcome::ConfirmedStop);
    // Without a profile, the packs' publishers are the build configuration's.
    fs::copy(&build_config, scratch.0.join("owner-build.toml"))?;
    let inspected = tinymachine(&cli)
        .env("TINYMACHINES_HOME", &scratch.0)
        .env("TINYMACHINES_APP_TRUST", "app.toml,fixture,1")
        .current_dir(&scratch.0)
        .args(["package", "inspect", "packed.tinymachine", "--json"])
        .output()?;
    assert!(inspected.status.success(), "{inspected:?}");
    let before = fs::read_dir(scratch.0.join("evidence"))?.count();
    let trust_file = |file: &str| scratch.0.join(file);
    let (app_trust, base_trust, first_trust, second_trust) = (
        trust_file("app.toml"),
        trust_file("base.toml"),
        trust_file("pack.toml"),
        trust_file("other-pack.toml"),
    );
    let packs = [
        tm_client::TrustSource {
            snapshot: &first_trust,
            publisher: "tools-fixture",
            minimum_generation: 1,
        },
        tm_client::TrustSource {
            snapshot: &second_trust,
            publisher: "other-fixture",
            minimum_generation: 1,
        },
    ];
    let mut local = tm_client::LocalRun {
        trust: tm_client::LaunchTrust {
            expected_application: PackageDigest::of(members.application),
            expected_boot_bundle: Some(tm_client::boot_digest(members.boot_base)?),
            application: tm_client::TrustSource {
                snapshot: &app_trust,
                publisher: "fixture",
                minimum_generation: 1,
            },
            boot_bundle: tm_client::TrustSource {
                snapshot: &base_trust,
                publisher: "boot-fixture",
                minimum_generation: 1,
            },
            packs: &packs,
        },
        policy: tm_client::LocalPolicy {
            digest: PackageDigest::of(b"test"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
        },
        evidence_root: &scratch.0.join("evidence"),
        evidence_key: &fs::read(scratch.0.join("evidence.der"))?,
        worker: &cli,
        model: None,
        warm: Default::default(),
        ahead: Default::default(),
    };
    let request = tm_client::LaunchRequest {
        application: &machine,
        boot_bundle: None,
    };
    let client = tm_client::Client::local();
    let mut ignore = |_, _: &str| Ok(());
    let sender = || software_signer().map_err(|error| std::io::Error::other(error.to_string()));
    assert!(matches!(
        client.run(&request, &local, sender, &vec![0; tm_client::MAX_BODY_LEN + 1], &mut ignore),
        Err(tm_client::TransientMailboxError::Setup(error)) if error.kind() == std::io::ErrorKind::InvalidInput
    ));
    assert_eq!(fs::read_dir(local.evidence_root)?.count(), before);
    let refused = client.run(&request, &local, sender, b"", &mut ignore)?;
    assert_eq!(
        refused.invocation.outcome(),
        tm_audit::MailboxOutcome::Refused(tm_audit::MailboxReason::InvalidProtocol),
    );
    // The VM boots beside the key's creation: without a key it is stopped, unasked.
    let unsigned = client.run(
        &request,
        &local,
        || Err(std::io::Error::other("no key")),
        b"",
        &mut |_, _| panic!("no input was signed"),
    );
    let Err(tm_client::TransientMailboxError::Launch(tm_client::ColdRunError::Attempt {
        attempt_id,
        reason: tm_runtime::launch::ColdFailure::MailboxUnavailable,
        receipt: Some(receipt),
        ..
    })) = &unsigned
    else {
        return Err(format!("expected a stopped launch: {unsigned:?}").into());
    };
    assert_eq!(
        verify_receipt(receipt.as_bytes(), &evidence_public, None)?.attempt_id(),
        attempt_id
    );
    let refused_receipt = local
        .evidence_root
        .join(refused.invocation.attempt_id())
        .join("audit/execution.receipt");
    let refused_receipt = verify_receipt(&fs::read(refused_receipt)?, &evidence_public, None)?;
    assert!(
        !refused_receipt.events().contains(&tm_audit::Event::Mailbox(
            tm_audit::MailboxEvent::DispatchFenced
        ))
    );
    // Keep the actual guest and both contributions unchanged while the
    // disposable publishers declare an empty reply. Its text must be withheld.
    let empty_reply = manifest.replace("reply = 'utf8'", "reply = 'empty'");
    let other_empty_reply = other_manifest.replace("reply = 'utf8'", "reply = 'empty'");
    let sign = |key: &PqdsaKeyPair, text: &str| {
        key.sign_msg(&[b"tinymachines/pack/manifest/v1\0", text.as_bytes()].concat())
            .map_err(|_| "fixture contract signature")
    };
    let empty_signature = sign(&pair, &empty_reply)?;
    let other_empty_signature = sign(&other_pair, &other_empty_reply)?;
    let verified_app = client.verify_application(
        &machine,
        tm_client::TrustSource {
            snapshot: &app_trust,
            publisher: "fixture",
            minimum_generation: 1,
        },
        &tm_package::GuestTarget::fixture(tm_package::GuestArch::Aarch64),
    )?;
    let modified_app = tm_package::seal_fixture_with_packs(
        tm_package::GuestArch::Aarch64,
        verified_app
            .artifact("app")
            .ok_or("missing verified entrypoint")?,
        tm_client::boot_digest(members.boot_base)?,
        &fs::read(scratch.0.join("app.der"))?,
        &[
            tm_package::pack::PackEvidence {
                manifest: empty_reply.as_bytes(),
                signature: empty_signature.as_ref(),
            },
            tm_package::pack::PackEvidence {
                manifest: other_empty_reply.as_bytes(),
                signature: other_empty_signature.as_ref(),
            },
        ],
        std::num::NonZeroU32::new(128),
    )?;
    let modified_machine = scratch.0.join("empty-reply.tinymachine");
    fs::write(
        &modified_machine,
        tm_runtime::machine::MachineMembers {
            application: &modified_app,
            boot_base: members.boot_base,
        }
        .encode()?,
    )?;
    local.trust.expected_application = PackageDigest::of(&modified_app);
    let (wrong_reply, wrong_stop) = call_once(
        &client,
        &tm_client::LaunchRequest {
            application: &modified_machine,
            boot_bundle: None,
        },
        &local,
    )?;
    assert_eq!(
        wrong_reply.outcome(),
        tm_audit::MailboxOutcome::Failed(tm_audit::MailboxReason::ResultWithheld)
    );
    assert!(wrong_reply.reply().is_none());
    assert_eq!(
        verify_receipt(wrong_stop.receipt.as_bytes(), &evidence_public, None)?.outcome(),
        Outcome::ConfirmedStop
    );
    if let Some(handoff) = std::env::var_os("TM_PACK_HANDOFF_DIR") {
        let handoff = PathBuf::from(handoff);
        DirBuilder::new().mode(0o700).create(&handoff)?;
        let public_profile = handoff.join("public-profile");
        DirBuilder::new().mode(0o700).create(&public_profile)?;
        for file in [
            "installed.toml",
            "app.toml",
            "base.toml",
            "pack.toml",
            "other-pack.toml",
        ] {
            fs::copy(installed.join(file), public_profile.join(file))?;
        }
        fs::copy(&machine, handoff.join("packed.tinymachine"))?;
        fs::copy(&cli, handoff.join("tinymachine"))?;
        fs::copy(scratch.0.join("input"), handoff.join("input"))?;
        eprintln!("disposable handoff retained at {}", handoff.display());
    }
    eprintln!(
        "pack machine sha384:{}; confirmed stop attempt {}",
        PackageDigest::of(&archive),
        verified.attempt_id()
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn witness_key(
    root: &Path,
    name: &str,
    publisher: &str,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "fixture key")?;
    let key = pair.to_pkcs8v1().map_err(|_| "fixture signer")?;
    let public = pair.public_key().as_ref();
    fs::write(root.join(format!("{name}.der")), key.as_ref())?;
    witness_trust(&root.join(format!("{name}.toml")), publisher, public)?;
    Ok((key.as_ref().to_vec(), public.to_vec()))
}

fn witness_trust(
    path: &Path,
    publisher: &str,
    public: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    fs::write(
        path,
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
         valid_from = {}\nvalid_until = {}\npublisher = '{publisher}'\npublic_key = '{hex}'\n\
         revoked_keys = []\nrevoked_manifests = []\n",
            now - 1,
            now + 3600
        ),
    )?;
    Ok(())
}

fn pack_contribution(file: &str) -> Vec<u8> {
    newc([
        ("opt", 0o40755, b"".as_slice()),
        ("opt/tinymachine", 0o40755, b"".as_slice()),
        (file, 0o100644, b"pack data".as_slice()),
    ])
}

fn newc<'a>(entries: impl IntoIterator<Item = (&'a str, usize, &'a [u8])>) -> Vec<u8> {
    use std::fmt::Write;
    let mut output = Vec::new();
    for (index, (name, mode, data)) in entries
        .into_iter()
        .chain([("TRAILER!!!", 0, b"".as_slice())])
        .enumerate()
    {
        let mut header = String::from("070701");
        for field in [
            index,
            mode,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0,
        ] {
            write!(&mut header, "{field:08x}").expect("format into String");
        }
        output.extend(header.bytes().chain(name.bytes()).chain([0]));
        output.resize(output.len().next_multiple_of(4), 0);
        output.extend_from_slice(data);
        output.resize(output.len().next_multiple_of(4), 0);
    }
    output
}

#[test]
fn native_bitbake_build_uses_disposable_scratch_and_requires_its_manifest()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_BITBAKE_BUILD_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    // The builder compiles one file: inline the private pipe ABI the app shares with init.
    fs::write(
        scratch.0.join("app.c"),
        include_str!("../tools/boot-bundle/mailbox-fixture-app.c").replace(
            "#include \"mailbox-app.h\"",
            include_str!("../tools/boot-bundle/mailbox-app.h"),
        ),
    )?;
    let definition = scratch.0.join("tinymachine.toml");
    let output = scratch.0.join("bitbake.tinymachine");
    let run = |selector: &str| -> Result<Output, Box<dyn std::error::Error>> {
        fs::write(
            &definition,
            format!("entrypoint = '/bin/app'\n[source]\nproject = '.'\nbuilder = '{selector}'\n"),
        )?;
        Ok(tinymachine(&cli)
            .arg("build")
            .arg(&definition)
            .arg("--config")
            .arg(fixture.join("owner-build.toml"))
            .arg("--output")
            .arg(&output)
            .arg("--json")
            .output()?)
    };
    let mismatch = run("nix")?;
    assert!(!mismatch.status.success(), "{mismatch:?}");
    assert!(!output.exists());
    let built = run("bitbake")?;
    assert!(built.status.success(), "{built:?}");
    let report: serde_json::Value = serde_json::from_slice(&built.stdout)?;
    assert_eq!(report["builder"], "bitbake");
    let machine = fs::read(&output)?;
    let members = tm_runtime::machine::MachineMembers::read(&machine)?;
    assert_eq!(
        report["application"],
        format!("sha384:{}", PackageDigest::of(members.application))
    );
    assert_eq!(
        report["machine"],
        format!("sha384:{}", PackageDigest::of(&machine))
    );
    Ok(())
}

#[test]
fn native_base_templates_share_the_verified_builder_and_sealer()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_NIX_BASE_TEMPLATE_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    let config = fixture.join("owner-build.toml");
    let run = |template: Option<&Path>, output: &Path, json: bool| {
        let mut command = tinymachine(&cli);
        command
            .args(["base", "build-template", "--config"])
            .arg(&config);
        if let Some(template) = template {
            command.arg("--template").arg(template);
        }
        if json {
            command.arg("--json");
        }
        command.arg(output).output()
    };
    let custom = scratch.0.join("custom.toml");
    fs::write(&custom, "[files]\nmessage = 'user fixture'\n")?;
    let bad = scratch.0.join("bad.toml");
    fs::write(&bad, "[files]\n'../init' = 'not allowed'\n")?;
    let rejected = scratch.0.join("rejected.boot");
    let refused = run(Some(&bad), &rejected, true)?;
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!rejected.exists());
    let default = scratch.0.join("default.boot");
    let report = run(None, &default, true)?;
    assert!(report.status.success(), "{report:?}");
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    assert_eq!(json["builder"], "nix");
    let digest = tm_client::boot_digest(&fs::read(default)?)?;
    assert_eq!(json["digest"], format!("sha384:{digest}"));
    let custom_out = scratch.0.join("custom.boot");
    let report = run(Some(&custom), &custom_out, false)?;
    assert!(report.status.success(), "{report:?}");
    let custom_digest = tm_client::boot_digest(&fs::read(custom_out)?)?;
    assert!(std::str::from_utf8(&report.stdout)?.contains(&custom_digest.to_string()));
    assert_ne!(custom_digest, digest);
    // The same builder compiles the mailbox init, and repeats it byte for byte.
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/boot-bundle");
    let build_init = |sources: &Path, output: &str, json: bool| {
        let mut command = tinymachine(&cli);
        command
            .args(["base", "build-init", "--config"])
            .arg(&config)
            .arg("--sources")
            .arg(sources);
        if json {
            command.arg("--json");
        }
        command.arg(scratch.0.join(output)).output()
    };
    let refused = build_init(&scratch.0, "no-sources", false)?;
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!scratch.0.join("no-sources").exists());
    let first = build_init(&sources, "init-a", true)?;
    assert!(first.status.success(), "{first:?}");
    let second = build_init(&sources, "init-b", false)?;
    assert!(second.status.success(), "{second:?}");
    let init = fs::read(scratch.0.join("init-a/initramfs.cpio"))?;
    assert_eq!(init, fs::read(scratch.0.join("init-b/initramfs.cpio"))?);
    let digest = PackageDigest::of(&init);
    let json: serde_json::Value = serde_json::from_slice(&first.stdout)?;
    assert_eq!(json["digest"], format!("sha384:{digest}"));
    assert!(std::str::from_utf8(&second.stdout)?.contains(&digest.to_string()));

    // Each base boots, and the guest reads the file its template put there.
    for name in ["app.der", "boot-trust.toml"] {
        fs::copy(fixture.join(name), scratch.0.join(name))?;
    }
    let app_key = fs::read(scratch.0.join("app.der"))?;
    let app_pair =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &app_key).map_err(|_| "fixture app key")?;
    witness_trust(
        &scratch.0.join("app.toml"),
        "fixture",
        app_pair.public_key().as_ref(),
    )?;
    witness_key(&scratch.0, "evidence", "evidence-fixture")?;
    DirBuilder::new()
        .mode(0o700)
        .create(scratch.0.join("observations"))?;
    let project = scratch.0.join("reader");
    DirBuilder::new().mode(0o700).create(&project)?;
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/hello/tinymachine.toml"
        ),
        project.join("tinymachine.toml"),
    )?;
    fs::write(
        project.join("app.c"),
        "#include <fcntl.h>\n#include <unistd.h>\n\
         int main(void) {\n\
         char text[128];\n\
         ssize_t n = read(open(\"/opt/tinymachine/message\", O_RDONLY), text, sizeof(text));\n\
         return n < 0 || write(1, text, n) != n;\n\
         }\n",
    )?;
    let input = scratch.0.join("empty");
    fs::write(&input, b"")?;
    for (base, message) in [
        ("default", "TinyMachines default development base\n"),
        ("custom", "user fixture"),
    ] {
        let archive = fs::read(scratch.0.join(format!("{base}.boot")))?;
        let build_config = scratch.0.join(format!("{base}-build.toml"));
        fs::write(
            &build_config,
            format!(
                "workload_base = '{base}.boot'\nworkload_base_pin = '{}'\napp_signing_key = 'app.der'\n\
                 [workload_base_trust]\nsnapshot = 'boot-trust.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n{}",
                tm_client::boot_digest(&archive)?,
                builder_tables(&fixture)?,
            ),
        )?;
        let app = scratch.0.join(format!("{base}.tinymachine"));
        let built = tinymachine(&cli)
            .arg("build")
            .arg(&project)
            .arg("--config")
            .arg(&build_config)
            .arg("--output")
            .arg(&app)
            .arg("--json")
            .output()?;
        assert!(built.status.success(), "{built:?}");
        let built: serde_json::Value = serde_json::from_slice(&built.stdout)?;
        let pin = built["application"]
            .as_str()
            .ok_or("missing application pin")?
            .trim_start_matches("sha384:");
        let run_config = scratch.0.join(format!("{base}-run.toml"));
        fs::write(
            &run_config,
            format!(
                "expected_application = '{pin}'\napp_trust = 'app.toml'\napp_publisher = 'fixture'\n\
                 app_minimum_generation = 1\nboot_trust = 'boot-trust.toml'\nboot_publisher = 'boot-fixture'\n\
                 boot_minimum_generation = 1\nmax_vcpus = 1\nmax_memory_mib = 128\n\
                 evidence = 'observations'\nevidence_key = 'evidence.der'\n"
            ),
        )?;
        let said = tinymachine(&cli)
            .args(["machine", "run"])
            .arg(&app)
            .arg("--config")
            .arg(&run_config)
            .arg("--input")
            .arg(&input)
            .arg("--json")
            .output()?;
        assert!(said.status.success(), "{said:?}");
        let said: serde_json::Value = serde_json::from_slice(&said.stdout)?;
        assert_eq!(said["stdout"], message, "{said}");
        assert_eq!(said["status"], "confirmed_stop", "{said}");
    }
    Ok(())
}

/// The documented `examples/checker` and `examples/hello`: build, call, and refuse.
#[test]
fn native_examples_reply_and_refuse_outside_the_grant() -> Result<(), Box<dyn std::error::Error>> {
    let (Some(builder), Some(mailbox)) = (
        native_input("TM_NIX_BUILD_FIXTURE_DIR"),
        native_input("TM_SLICE5_MAILBOX_PROBE_DIR"),
    ) else {
        return Ok(());
    };
    let (builder, mailbox) = (PathBuf::from(builder), PathBuf::from(mailbox));
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    let (boot_key, _) = witness_key(&scratch.0, "base", "boot-fixture")?;
    let (_, evidence_public) = witness_key(&scratch.0, "evidence", "evidence-fixture")?;
    let app_key = fs::read(builder.join("app.der"))?;
    fs::write(scratch.0.join("app.der"), &app_key)?;
    let app_pair =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &app_key).map_err(|_| "fixture app key")?;
    witness_trust(
        &scratch.0.join("app.toml"),
        "fixture",
        app_pair.public_key().as_ref(),
    )?;
    let base = tm_runtime::boot::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(mailbox.join("Image"))?,
        &fs::read(mailbox.join("initramfs.cpio"))?,
        PackageDigest::of(&fs::read(mailbox.join("boot.provenance"))?),
        &boot_key,
    )?;
    fs::write(scratch.0.join("parent.boot"), &base)?;
    let build_config = scratch.0.join("build.toml");
    fs::write(
        &build_config,
        format!(
            "workload_base = 'parent.boot'\nworkload_base_pin = '{}'\napp_signing_key = 'app.der'\n\
             [workload_base_trust]\nsnapshot = 'base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n{}",
            tm_client::boot_digest(&base)?,
            builder_tables(&builder)?,
        ),
    )?;
    let app = scratch.0.join("checker.tinymachine");
    let built = tinymachine(&cli)
        .arg("build")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/checker"))
        .arg("--config")
        .arg(&build_config)
        .arg("--output")
        .arg(&app)
        .arg("--json")
        .output()?;
    assert!(built.status.success(), "{built:?}");
    let built: serde_json::Value = serde_json::from_slice(&built.stdout)?;
    let pin = built["application"]
        .as_str()
        .ok_or("missing application pin")?
        .trim_start_matches("sha384:")
        .to_owned();
    let config = |name: &str, memory: u32| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = scratch.0.join(name);
        fs::write(
            &path,
            format!(
                "expected_application = '{pin}'\napp_trust = 'app.toml'\napp_publisher = 'fixture'\n\
                 app_minimum_generation = 1\nboot_trust = 'base.toml'\nboot_publisher = 'boot-fixture'\n\
                 boot_minimum_generation = 1\nmax_vcpus = 1\nmax_memory_mib = {memory}\n\
                 evidence = 'observations'\nevidence_key = 'evidence.der'\n"
            ),
        )?;
        Ok(path)
    };
    let evidence = scratch.0.join("observations");
    DirBuilder::new().mode(0o700).create(&evidence)?;
    let check = |config: &Path,
                 artifact: &[u8]|
     -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
        let input = scratch.0.join("artifact");
        fs::write(&input, artifact)?;
        let output = tinymachine(&cli)
            .args(["machine", "run"])
            .arg(&app)
            .arg("--config")
            .arg(config)
            .arg("--input")
            .arg(&input)
            .arg("--json")
            .output()?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    };
    let granted = config("run.toml", 128)?;
    let (ok, accepted) = check(&granted, b"name = 'demo'\nversion = 1\n")?;
    assert!(ok, "{accepted}");
    let (ok, rejected) = check(&granted, b"name = 'demo'\nversion = 1 \n")?;
    assert!(ok, "{rejected}");
    let (ok, refused) = check(&config("small.toml", 64)?, b"never read\n")?;
    assert!(!ok, "{refused}");
    assert_eq!(
        accepted["stdout"],
        "{\"accepted\":true,\"lines\":2,\"bytes\":26}\n"
    );
    assert_eq!(
        rejected["stdout"],
        "{\"accepted\":false,\"line\":2,\"reason\":\"trailing whitespace\"}\n"
    );
    assert_eq!(refused["reason"], "resource_ceiling");
    // The first example anyone runs: hello, built the same way and answered by the mailbox.
    let hello = scratch.0.join("hello.tinymachine");
    let built = tinymachine(&cli)
        .arg("build")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/hello"))
        .arg("--config")
        .arg(&build_config)
        .arg("--output")
        .arg(&hello)
        .arg("--json")
        .output()?;
    assert!(built.status.success(), "{built:?}");
    let built: serde_json::Value = serde_json::from_slice(&built.stdout)?;
    let hello_pin = built["application"]
        .as_str()
        .ok_or("missing application pin")?
        .trim_start_matches("sha384:");
    let hello_config = scratch.0.join("hello.toml");
    fs::write(
        &hello_config,
        fs::read_to_string(&granted)?.replace(&pin, hello_pin),
    )?;
    let input = scratch.0.join("empty");
    fs::write(&input, b"")?;
    let said = tinymachine(&cli)
        .args(["machine", "run"])
        .arg(&hello)
        .arg("--config")
        .arg(&hello_config)
        .arg("--input")
        .arg(&input)
        .arg("--json")
        .output()?;
    assert!(said.status.success(), "{said:?}");
    let said: serde_json::Value = serde_json::from_slice(&said.stdout)?;
    assert_eq!(said["stdout"], "hello\n", "{said}");
    assert_eq!(said["status"], "confirmed_stop", "{said}");
    let public = scratch.0.join("evidence.public");
    fs::write(&public, evidence_public)?;
    let inspect = tinymachine(&cli)
        .args(["machine", "inspect"])
        .arg(refused["attempt_id"].as_str().ok_or("refused attempt")?)
        .arg("--evidence-root")
        .arg(&evidence)
        .arg("--trust")
        .arg(&public)
        .arg("--json")
        .output()?;
    assert!(inspect.status.success(), "{inspect:?}");
    let inspect: serde_json::Value = serde_json::from_slice(&inspect.stdout)?;
    assert_eq!(
        inspect["diagnosis"]["guest_may_have_run"], false,
        "{inspect}"
    );
    Ok(())
}

/// The edit loop: enroll once, edit a reply, and see the changed reply through
/// normal verification and admission, with no digest to pin by hand.
#[test]
fn native_dev_loop_shows_an_edited_reply() -> Result<(), Box<dyn std::error::Error>> {
    let (Some(builder), Some(mailbox)) = (
        native_input("TM_NIX_BUILD_FIXTURE_DIR"),
        native_input("TM_SLICE5_MAILBOX_PROBE_DIR"),
    ) else {
        return Ok(());
    };
    let (builder, mailbox) = (PathBuf::from(builder), PathBuf::from(mailbox));
    let scratch = Scratch::new()?;
    let cli = scratch.entitled_cli()?;
    let (boot_key, _) = witness_key(&scratch.0, "base", "boot-fixture")?;
    let base = tm_runtime::boot::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(mailbox.join("Image"))?,
        &fs::read(mailbox.join("initramfs.cpio"))?,
        PackageDigest::of(&fs::read(mailbox.join("boot.provenance"))?),
        &boot_key,
    )?;
    fs::write(scratch.0.join("parent.boot"), &base)?;
    // The operator's toolchain and base. It names no signing key and no pin.
    let config = scratch.0.join("owner-build.toml");
    fs::write(
        &config,
        format!(
            "workload_base = 'parent.boot'\nworkload_base_pin = '{}'\n\
             [workload_base_trust]\nsnapshot = 'base.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1\n{}",
            tm_client::boot_digest(&base)?,
            builder_tables(&builder)?,
        ),
    )?;
    let project = scratch.0.join("hello");
    let created = tinymachine(&cli).arg("init").arg(&project).output()?;
    assert!(created.status.success(), "{created:?}");
    let input = scratch.0.join("empty");
    fs::write(&input, b"")?;
    let home = scratch.0.join("home");
    let run = |args: &[&str]| -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
        let output = tinymachine(&cli)
            .env("TINYMACHINES_HOME", &home)
            .args(["machine", "run"])
            .args(args)
            .arg("--json")
            .output()?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    };
    let say = |project: &Path| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let (ok, said) = run(&[
            project.to_str().ok_or("path")?,
            "--config",
            config.to_str().ok_or("path")?,
            "--input",
            input.to_str().ok_or("path")?,
        ])?;
        assert!(ok, "{said}");
        Ok(said)
    };

    // The first run enrolls this host's signer. Without --input the call is empty.
    assert!(!home.join("state/keys/app.trust").exists());
    let (ok, said) = run(&[
        project.to_str().ok_or("path")?,
        "--config",
        config.to_str().ok_or("path")?,
    ])?;
    assert!(ok, "{said}");
    assert_eq!(said["stdout"], "hello\n", "{said}");
    assert!(home.join("state/keys/app.trust").exists());

    assert_eq!(say(&project)?["stdout"], "hello\n");
    let edited = fs::read_to_string(project.join("app.c"))?.replace("hello", "goodbye");
    fs::write(project.join("app.c"), edited)?;
    let start = std::time::Instant::now();
    let said = say(&project)?;
    eprintln!("edit to reply: {:?}", start.elapsed());
    assert_eq!(said["stdout"], "goodbye\n", "{said}");
    assert_eq!(said["status"], "confirmed_stop", "{said}");
    let mut archives = 0;
    for entry in fs::read_dir(home.join("state/dev"))? {
        archives += usize::from(entry?.path().extension() == Some("tinymachine".as_ref()));
    }
    assert_eq!(archives, 1, "only the newest build is kept");

    // What `build` writes runs on the same trust, with nothing else named.
    let owner = fs::read_to_string(&config)?
        .replace("'parent.boot'", "'../parent.boot'")
        .replace("'base.toml'", "'../base.toml'");
    fs::write(home.join("owner-build.toml"), owner)?;
    let app = scratch.0.join("hello.tinymachine");
    let built = tinymachine(&cli)
        .env("TINYMACHINES_HOME", &home)
        .arg("build")
        .arg(&project)
        .arg("--output")
        .arg(&app)
        .output()?;
    assert!(built.status.success(), "{built:?}");
    let (ok, said) = run(&[app.to_str().ok_or("path")?])?;
    assert!(ok, "{said}");
    assert_eq!(said["stdout"], "goodbye\n", "{said}");
    Ok(())
}
