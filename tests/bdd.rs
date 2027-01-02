//! Runs the Gherkin scenarios in `tests/features` against the real binary.
//!
//! Scenarios tagged `@vm` boot guests and need `TM_BDD_FIXTURES`: the directory
//! `just coverage-fixtures` builds on a Mac, or `tools/seed/linux-fixtures.sh`
//! on Linux, where `TM_FIRECRACKER` also names the VMM. `@builder` needs the
//! Apple Silicon builder, `@macos` a Mac, `@linux` Linux, `@timing` a release build
//! (`TM_BDD_TIMING`). `just bdd` sets all of these. Skipped scenarios are listed.
//! `@images` pulls public images and boots them on the base `image` of the build
//! configuration `TM_BDD_IMAGES` names; only `just images` sets it.
//! `TM_BDD_ONLY=text` runs the scenarios whose name contains the text.
//! `@slow` scenarios run the README's recipes and take hours; `TM_BDD_SLOW` runs them.
//! A README command that no scenario runs fails the tests.
//! `TM_BDD_LAUNCH_TRACE=1` prints CLI phase timings for the cold-launch scenario.
//! Run it separately from `TM_BDD_TIMING` qualification.
//! `TM_BDD_LAUNCH_BUDGET_MS` accepts only the approved test budgets 300 (default)
//! or 500 milliseconds. The owner selects 500 for Pi4/rpi1; Pi5/rpi2 and other existing targets
//! remain at 300. This sets no production timeout and does not detect hardware.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tm_package::PackageDigest;

#[path = "support/readme.rs"]
mod readme;
use readme::Readme;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

struct Scenario {
    name: String,
    tags: Vec<String>,
    steps: Vec<String>,
}

fn scenarios() -> Result<Vec<Scenario>> {
    let mut files: Vec<_> = fs::read_dir(format!("{ROOT}/tests/features"))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    files.retain(|path| path.extension().is_some_and(|ext| ext == "feature"));
    files.sort();
    let mut all = Vec::new();
    for file in files {
        let (mut tags, mut background, mut current) = (Vec::new(), Vec::new(), None::<Scenario>);
        let mut feature_tags: Vec<String> = Vec::new();
        for (number, line) in fs::read_to_string(&file)?.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line == "Background:" {
            } else if line.starts_with('@') {
                tags.extend(line.split_whitespace().map(String::from));
            } else if line.starts_with("Feature:") {
                feature_tags = std::mem::take(&mut tags);
            } else if let Some(name) = line.strip_prefix("Scenario:") {
                all.extend(current.take());
                let mut own = feature_tags.clone();
                own.append(&mut tags);
                current = Some(Scenario {
                    name: name.trim().into(),
                    tags: own,
                    steps: background.clone(),
                });
            } else if let Some(step) = ["Given ", "When ", "Then ", "And "]
                .iter()
                .find_map(|word| line.strip_prefix(word))
            {
                match &mut current {
                    Some(scenario) => scenario.steps.push(step.into()),
                    None => background.push(step.to_string()),
                }
            } else {
                return Err(
                    format!("{}:{}: not Gherkin: {line}", file.display(), number + 1).into(),
                );
            }
        }
        all.extend(current);
    }
    Ok(all)
}

/// The double-quoted parts of a step, and the step with each replaced by `""`.
fn quoted(step: &str) -> (String, Vec<String>) {
    let mut shape = String::new();
    let mut values = Vec::new();
    for (i, part) in step.split('"').enumerate() {
        if i % 2 == 0 {
            shape.push_str(part);
        } else {
            shape.push_str("\"\"");
            values.push(part.to_string());
        }
    }
    (shape, values)
}

/// The table that pins that VMM in a configuration, or nothing for HVF.
fn firecracker_pin() -> Result<String> {
    let Some(program) = firecracker() else {
        return Ok(String::new());
    };
    let program = fs::canonicalize(program)?;
    Ok(format!(
        "\n[firecracker]\nprogram = '{}'\nsha384 = '{}'\n",
        program.display(),
        PackageDigest::of(&fs::read(&program)?)
    ))
}

/// The same as a `--firecracker` value.
fn firecracker_flag() -> Result<String> {
    let Some(program) = firecracker() else {
        return Ok(String::new());
    };
    let digest = PackageDigest::of(&fs::read(&program)?);
    Ok(format!("{},{digest}", fs::canonicalize(program)?.display()))
}

/// The VMM that selects the Linux backend. Elsewhere HVF needs no selection.
fn firecracker() -> Option<PathBuf> {
    std::env::var_os("TM_FIRECRACKER")
        .filter(|_| cfg!(target_os = "linux"))
        .map(PathBuf::from)
}

fn launch_budget_ms(value: Option<&OsStr>) -> Result<u64> {
    let Some(value) = value else {
        return Ok(300);
    };
    match value.to_str() {
        Some("300") => Ok(300),
        Some("500") => Ok(500),
        _ => Err(format!(
            "TM_BDD_LAUNCH_BUDGET_MS must be an approved budget (300 or 500 milliseconds); got {value:?}"
        )
        .into()),
    }
}

fn timing(label: &str, took: Duration, budget: Duration, enforce: bool) -> Result {
    let mode = if enforce {
        "enforced (TM_BDD_TIMING)"
    } else {
        "observation only (TM_BDD_TIMING unset; not a qualified gate)"
    };
    println!("      {label}: {took:?}; target < {budget:?}; {mode}");
    if enforce && took >= budget {
        return Err(format!("{label}: took {took:?}, expected < {budget:?}").into());
    }
    Ok(())
}

struct World {
    dir: PathBuf,
    binary: PathBuf,
    vars: BTreeMap<String, String>,
    last: Option<Output>,
    took: Duration,
    trace_launch: bool,
    background: Vec<(Child, PathBuf, Instant)>,
    /// The typed pack is a software disk, and the base mounts it.
    disk: bool,
    /// The program is a script, and that disk has its interpreter.
    script: bool,
    /// What the README's placeholders stand for in this scenario.
    means: Vec<(String, String)>,
    /// The program is plain: the typed pack declares no input or reply.
    plain: bool,
    /// The size in MiB a machine with that disk is sealed with, if not 512.
    memory: Option<u32>,
}

impl Drop for World {
    fn drop(&mut self) {
        for (child, _, _) in &mut self.background {
            let _ = child.kill();
            let _ = child.wait();
        }
        // A detached run outlives its scenario unless it is stopped.
        if let Ok(runs) = fs::read_dir(self.dir.join("home/state/runs")) {
            for run in runs.flatten() {
                let _ = self
                    .command(&["machine".into(), "stop".into()])
                    .arg(run.file_name())
                    .output();
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl World {
    fn command(&self, args: &[String]) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .args(args)
            .current_dir(&self.dir)
            .env("TINYMACHINES_HOME", self.dir.join("home"));
        command
    }

    /// The README's text with this scenario's values for its placeholders.
    fn filled(&self, text: &str) -> String {
        self.means
            .iter()
            .fold(text.to_string(), |text, (from, to)| text.replace(from, to))
    }

    /// README text as a shell script, run as a reader would run it.
    fn shell(&self, text: &str) -> Result<Command> {
        let script = self.filled(text);
        let path = std::env::join_paths(
            std::iter::once(self.binary.parent().ok_or("no parent directory")?.into()).chain(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
            ),
        )?;
        let mut command = Command::new("/bin/sh");
        // Recipes and Cargo run from the checkout; the rest in the scenario's folder.
        let checkout = script
            .split_whitespace()
            .any(|word| word == "just" || word == "cargo");
        command
            .args(["-euc", &script])
            .current_dir(if checkout { Path::new(ROOT) } else { &self.dir })
            .env("PATH", path)
            .env("TINYMACHINES_HOME", self.dir.join("home"))
            .stdin(Stdio::null());
        // What a command starts must not repeat this run.
        for name in [
            "TM_BDD_SLOW",
            "TM_BDD_ONLY",
            "TM_BDD_TIMING",
            "TM_BDD_REQUIRE_VM",
        ] {
            command.env_remove(name);
        }
        if !script.contains("TM_BDD_") {
            command.env_remove("TM_BDD_FIXTURES");
        }
        Ok(command)
    }

    fn readme_works(&mut self, scripts: &[String]) -> Result {
        if scripts.is_empty() {
            return Err("README.md has no such command".into());
        }
        for script in scripts {
            let started = Instant::now();
            let output = self.shell(script)?.output()?;
            self.took = started.elapsed();
            let ok = output.status.success();
            self.last = Some(output);
            if !ok {
                return Err(format!("README command failed: {script}").into());
            }
        }
        Ok(())
    }

    fn expand(&self, text: &str) -> Result<String> {
        let mut text = text.to_string();
        for (name, value) in &self.vars {
            text = text.replace(&format!("${{{name}}}"), value);
        }
        if text.contains("${") {
            return Err(format!("unset variable in {text:?}").into());
        }
        Ok(text)
    }

    fn args(&self, line: &str) -> Result<Vec<String>> {
        Ok(self
            .expand(line)?
            .split_whitespace()
            .map(String::from)
            .collect())
    }

    fn run(&mut self, args: &[String]) -> Result {
        let mut command = self.command(args);
        if self.trace_launch && args.starts_with(&["machine".into(), "run".into()]) {
            command
                .env("RUST_LOG", "off,tm_telemetry=debug")
                .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
        }
        let started = Instant::now();
        let output = command.stdin(Stdio::null()).output()?;
        self.took = started.elapsed();
        self.last = Some(output);
        Ok(())
    }

    fn succeed(&mut self, line: &str) -> Result {
        let args = self.args(line)?;
        self.run(&args)?;
        if self.last()?.status.success() {
            Ok(())
        } else {
            Err(format!("{line:?} failed").into())
        }
    }

    /// Wait for the newest background command, and say whether it succeeded.
    fn join_background(&mut self) -> Result<bool> {
        let (mut child, log, _) = self.background.pop().ok_or("nothing is running")?;
        let status = child.wait()?;
        self.last = Some(Output {
            status,
            stdout: fs::read(&log)?,
            stderr: fs::read(log.with_extension("err"))?,
        });
        Ok(status.success())
    }

    fn last(&self) -> Result<&Output> {
        self.last
            .as_ref()
            .ok_or_else(|| "no command has run".into())
    }

    fn text(&self) -> String {
        self.last.as_ref().map_or_else(String::new, |output| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> Result {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(self.dir.join(name))?;
        file.write_all(bytes)?;
        Ok(())
    }

    fn private_dir(&self, name: &str) -> Result {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.dir.join(name))?;
        Ok(())
    }

    fn read(&self, path: &str) -> Result<String> {
        Ok(fs::read_to_string(self.dir.join(path))?)
    }

    fn digest(&self, path: &str) -> Result<String> {
        Ok(PackageDigest::of(&fs::read(self.dir.join(path))?).to_string())
    }

    fn base_digest(&self, path: &str) -> Result<String> {
        Ok(tm_client::boot_digest(&fs::read(self.dir.join(path))?)?.to_string())
    }

    /// What `just run` sets up: a mailbox base and the example build configuration.
    fn developer_machine(&mut self) -> Result {
        let fixtures =
            PathBuf::from(std::env::var_os("TM_BDD_FIXTURES").ok_or("TM_BDD_FIXTURES is unset")?);
        self.private_dir("home")?;
        self.private_dir("owner")?;
        let mailbox = fixtures.join("mailbox");
        let seal = format!(
            "base seal-fixture --arch {1} --kernel {0}/Image \
             --initramfs {0}/initramfs.cpio --provenance {0}/boot.provenance",
            mailbox.display(),
            std::env::consts::ARCH
        ) + if self.disk { " --software-mount" } else { "" };
        if cfg!(target_os = "linux") {
            // No builder here, so no template.
            self.builderless_owner(&seal)?;
            return self.succeed("init hello");
        }
        for entry in fs::read_dir(fixtures.join("template"))? {
            let entry = entry?;
            // Copying clones the large builder disk on APFS.
            fs::copy(entry.path(), self.dir.join("owner").join(entry.file_name()))?;
        }
        self.succeed(&format!("{seal} --key owner/boot.der owner/mailbox.boot"))?;
        let config = fs::read_to_string(format!("{ROOT}/examples/config/owner-build.toml"))?
            .replace(
                "<digest `base seal-fixture` prints, 96 hex digits>",
                &self.base_digest("owner/mailbox.boot")?,
            )
            .replace(
                "<SHA-384 of builder.toml, 96 hex digits>",
                &self.digest("owner/builder.toml")?,
            );
        self.write("owner/owner-build.toml", config.as_bytes(), 0o600)?;
        self.succeed("trust enroll")?;
        self.succeed("init hello")?;
        for name in ["app-trust.toml", "boot-trust.toml"] {
            fs::copy(
                fixtures.join("boot").join(name),
                self.dir.join("owner").join(name),
            )?;
        }
        Ok(())
    }

    /// An owner config with no builder, for `package seal`. Two developer
    /// signers, because a launch refuses one key for both roles: the second in
    /// its own home. `seal` is the base command without its key and output.
    fn builderless_owner(&mut self, seal: &str) -> Result {
        self.succeed("trust enroll")?;
        let boot = self.dir.join("owner/boot-signer");
        let enrolled = self
            .command(&["trust".into(), "enroll".into()])
            .env("TINYMACHINES_HOME", &boot)
            .output()?;
        if !enrolled.status.success() {
            return Err("could not enroll the boot signer".into());
        }
        self.succeed(&format!(
            "{seal} --key owner/boot-signer/state/keys/app.pkcs8 owner/mailbox.boot"
        ))?;
        let trust = self.read("home/state/keys/app.trust")?;
        self.write("owner/app-trust.toml", trust.as_bytes(), 0o600)?;
        let trust = self
            .read("owner/boot-signer/state/keys/app.trust")?
            .replace("publisher = 'fixture'", "publisher = 'boot-fixture'");
        self.write("owner/boot-trust.toml", trust.as_bytes(), 0o600)?;
        let config = format!(
            "workload_base = 'mailbox.boot'\nworkload_base_pin = '{}'\n\
             app_signing_key = '../home/state/keys/app.pkcs8'\n\
             boot_signing_key = 'boot-signer/state/keys/app.pkcs8'\n\
             [workload_base_trust]\nsnapshot = 'boot-trust.toml'\n\
             publisher = 'boot-fixture'\nminimum_generation = 1\n",
            self.base_digest("owner/mailbox.boot")?
        ) + &firecracker_pin()?;
        self.write("owner/owner-build.toml", config.as_bytes(), 0o600)
    }

    /// Name the typed pack in the owner config, with its own publisher's trust.
    fn provision_pack(&mut self) -> Result {
        let config = self.read("owner/owner-build.toml")?
            + &format!(
                "\n[prepared_base_trust]\nsnapshot = 'boot-trust.toml'\n\
                 publisher = 'boot-fixture'\nminimum_generation = 1\n\
                 [pack_sources.typed]\narchive = 'typed.tinypack'\narchive_pin = '{}'\n\
                 [pack_sources.typed.trust]\nsnapshot = 'pack-trust.toml'\n\
                 publisher = 'pack-fixture'\nminimum_generation = 1\n",
                self.vars["pin"]
            );
        self.write("owner/owner-build.toml", config.as_bytes(), 0o600)
    }

    /// The example policy, with room for the larger machine a disk needs.
    fn sized(&self, config: &str) -> String {
        if self.disk {
            let ceiling = format!("max_memory_mib = {}", self.memory.unwrap_or(512));
            config.replace("max_memory_mib = 128", &ceiling)
        } else {
            config.into()
        }
    }

    fn compile(&self, source: &str, program: &str) -> Result {
        let status = Command::new("cc")
            .args(["-static", "-Os", "-o", program, source])
            .current_dir(&self.dir)
            .status()?;
        if !status.success() {
            return Err(format!("cc could not build {program}").into());
        }
        Ok(())
    }

    /// An ext4 disk holding one file, and a script's interpreter if needed, which
    /// the guest mounts at `/software/typed`.
    fn software_disk(&self) -> Result {
        use mkext4::{FsBuilder, Meta, Options, ROOT as TOP, sink::FileSink};
        let mut disk = FsBuilder::new(Options::new(16 << 20, *b"tinymachines-bdd", 0))?;
        let marker = disk.file(TOP, "marker", Meta::new(0o644, 0, 0, (0, 0)), 6)?;
        let mut show = None;
        if self.script {
            let source = format!("{ROOT}/tests/features/projects/script/show.c");
            self.compile(&source, "owner/show")?;
            let program = fs::read(self.dir.join("owner/show"))?;
            let meta = Meta::new(0o755, 0, 0, (0, 0));
            show = Some((disk.file(TOP, "show", meta, program.len() as u64)?, program));
        }
        let layout = disk.seal()?;
        let mut sink = FileSink::create(&self.dir.join("owner/disk.ext4"), layout.image_len())?;
        let mut writer = layout.writer(&mut sink)?;
        writer.fill(marker, &mut &b"marker"[..])?;
        if let Some((file, program)) = show {
            writer.fill(file, &mut &program[..])?;
        }
        writer.finish()?;
        Ok(())
    }

    /// A second pack, which only adds a file, from the typed pack's publisher.
    fn extra_pack(&mut self, arch: &str) -> Result {
        self.write("owner/extra.cpio", &newc("opt/tinymachine/extra"), 0o600)?;
        self.succeed(&format!(
            "--json package seal-pack --pack-version 1 --name extra --publisher pack-fixture --arch {arch} \
             --rootfs owner/extra.cpio \
             --key owner/pack-signer/state/keys/app.pkcs8 owner/extra.tinypack"
        ))?;
        self.save("archive_pin", "extra_pin")?;
        let config = self.read("owner/owner-build.toml")?
            + &format!(
                "\n[pack_sources.extra]\narchive = 'extra.tinypack'\narchive_pin = '{}'\n\
                 [pack_sources.extra.trust]\nsnapshot = 'pack-trust.toml'\n\
                 publisher = 'pack-fixture'\nminimum_generation = 1\n",
                self.vars["extra_pin"]
            );
        self.write("owner/owner-build.toml", config.as_bytes(), 0o600)
    }

    /// A pack whose signed contract says a call's input and reply are text,
    /// from a publisher of its own.
    fn typed_pack(&mut self, arch: &str) -> Result {
        let enrolled = self
            .command(&["trust".into(), "enroll".into()])
            .env("TINYMACHINES_HOME", self.dir.join("owner/pack-signer"))
            .output()?;
        if !enrolled.status.success() {
            return Err("could not enroll the pack signer".into());
        }
        let trust = self
            .read("owner/pack-signer/state/keys/app.trust")?
            .replace("publisher = 'fixture'", "publisher = 'pack-fixture'");
        self.write("owner/pack-trust.toml", trust.as_bytes(), 0o600)?;
        let contents = if self.disk {
            self.software_disk()?;
            "--disk owner/disk.ext4"
        } else {
            self.write("owner/pack.cpio", &newc("opt/tinymachine/typed"), 0o600)?;
            "--rootfs owner/pack.cpio"
        };
        // Only a program written for calls has one.
        let contract = if self.script || self.plain {
            ""
        } else {
            "--input utf8 --reply utf8 "
        };
        // The script's interpreter is also an application the pack offers.
        let applications = if self.script {
            let show = "application = [{ name = 'show', program = 'show', \
                        takes_args = true, env = ['K'] }]";
            self.write("owner/apps.toml", show.as_bytes(), 0o600)?;
            "--applications owner/apps.toml "
        } else {
            ""
        };
        self.succeed(&format!(
            "--json package seal-pack --pack-version 1 --name typed --publisher pack-fixture --arch {arch} \
             {contents} {contract}{applications}\
             --key owner/pack-signer/state/keys/app.pkcs8 owner/typed.tinypack"
        ))?;
        self.save("archive_pin", "pin")
    }

    /// Build with this machine's own `owner-build.toml` and nothing else: it names no
    /// application key, and no run configuration is written.
    fn built_here(&mut self, pack: bool) -> Result {
        self.developer_machine()?;
        if pack {
            self.typed_pack(std::env::consts::ARCH)?;
            self.provision_pack()?;
            let source = format!("{ROOT}/tests/features/projects/typed/app.c");
            fs::copy(source, self.dir.join("hello/app.c"))?;
        }
        for entry in fs::read_dir(self.dir.join("owner"))? {
            let path = entry?.path();
            let name = path.file_name().ok_or("no file name")?;
            if path.is_file() {
                fs::copy(&path, self.dir.join("home").join(name))?;
            }
        }
        let config: String = self
            .read("owner/owner-build.toml")?
            .replace("'boot-signer/", "'../owner/boot-signer/")
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("app_signing_key"))
            .collect();
        self.write("home/owner-build.toml", config.as_bytes(), 0o600)?;
        // The scenario is about the first machine this signer signs.
        fs::remove_file(self.dir.join("home/state/keys/app.trust"))?;
        let pack = if pack { "--pack typed " } else { "" };
        self.succeed(&if cfg!(target_os = "linux") {
            self.compile("hello/app.c", "owner/app")?;
            format!("--json package seal --program owner/app {pack}app.tinymachine")
        } else {
            // What the builder makes stays in the machine, so this stands in for it.
            let fixtures = std::env::var_os("TM_BDD_FIXTURES").ok_or("TM_BDD_FIXTURES is unset")?;
            let program = Path::new(&fixtures).join("boot/fixture-app");
            fs::copy(program, self.dir.join("owner/app"))?;
            format!("--json build hello {pack}-o app.tinymachine")
        })?;
        self.save("signer_enrolled", "enrolled")?;
        for (pointer, name) in [("application", "app"), ("base", "base")] {
            self.save(pointer, name)?;
            let digest = self.vars[name].trim_start_matches("sha384:").to_string();
            self.vars.insert(name.into(), digest);
        }
        Ok(())
    }

    /// Build a project and provision the two example run configurations for it.
    fn built_machine(&mut self, project: &str, pack: bool) -> Result {
        let mut with = "";
        if pack {
            self.typed_pack(std::env::consts::ARCH)?;
            self.provision_pack()?;
            with = "--pack typed ";
            if !self.disk {
                self.extra_pack(std::env::consts::ARCH)?;
                with = "--pack typed --pack extra ";
            }
        }
        // Only the Mac has a builder; elsewhere the host C compiler makes the
        // program and `package seal` puts it in a machine.
        let make = if cfg!(target_os = "linux") {
            if !self.script {
                self.compile(&format!("{project}/app.c"), "owner/app")?;
            }
            "package seal --program owner/app".into()
        } else {
            format!("build {project} -o")
        };
        let out = "owner/app.tinymachine";
        // A machine with a software disk boots larger than the starter's request.
        let mut config = String::from("--config owner/owner-build.toml --json");
        if self.disk {
            config = format!("--memory-mib {} {config}", self.memory.unwrap_or(512));
        }
        self.succeed(&if cfg!(target_os = "linux") {
            format!("{make} {with}{config} {out}")
        } else {
            format!("{make} {out} {with}{config}")
        })?;
        self.install(with.matches("--pack").count())?;
        self.succeed("init")
    }

    /// Write both example run configurations for the machine just sealed.
    fn install(&mut self, packs: usize) -> Result {
        self.save("application", "app")?;
        self.save("base", "base")?;
        for name in ["app", "base"] {
            let digest = self.vars[name].trim_start_matches("sha384:").to_string();
            self.vars.insert(name.into(), digest);
        }
        let backend = firecracker_pin()?;
        // One entry for each pack, in signed order.
        let entry = "\n[[packs]]\ntrust = 'pack-trust.toml'\npublisher = 'pack-fixture'\n\
                     minimum_generation = 1\n";
        let entries = &entry.repeat(packs);
        let example = |name: &str| -> Result<String> {
            Ok(fs::read_to_string(format!(
                "{ROOT}/examples/config/{name}"
            ))?)
        };
        let run = example("run.toml")?
            .replace(
                "<SHA-384 of the application that `build` reports>",
                &self.vars["app"],
            )
            .replace("../state/", "../home/state/")
            + &backend
            + entries;
        self.write("owner/run.toml", self.sized(&run).as_bytes(), 0o600)?;
        let installed = example("installed.toml")?
            .replace("<SHA-384 of the signed application>", &self.vars["app"])
            .replace("<digest of the signed base>", &self.vars["base"])
            + &backend
            + entries;
        self.write(
            "home/installed.toml",
            self.sized(&installed).as_bytes(),
            0o600,
        )?;
        let trusts = ["app-trust.toml", "boot-trust.toml", "pack-trust.toml"];
        for name in &trusts[..if packs > 0 { 3 } else { 2 }] {
            let trust = fs::read(self.dir.join("owner").join(name))?;
            self.write(&format!("home/{name}"), &trust, 0o600)?;
        }
        Ok(())
    }

    fn save(&mut self, pointer: &str, name: &str) -> Result {
        let stdout = String::from_utf8_lossy(&self.last()?.stdout).into_owned();
        // Streaming commands print one JSON value a line; the last is the result.
        let value: serde_json::Value =
            serde_json::from_str(stdout.lines().last().ok_or("no output to read")?)?;
        let found = value
            .pointer(&format!("/{}", pointer.replace('.', "/")))
            .ok_or_else(|| format!("no {pointer} in {value}"))?;
        let found = found
            .as_str()
            .map_or_else(|| found.to_string(), String::from);
        self.vars.insert(name.into(), found);
        Ok(())
    }

    /// The one process that owns the detached run of this scenario.
    fn move_sender_key(&self, from: &str, to: &str) -> Result<()> {
        for name in ["client.pkcs8", "client.public"] {
            let key = self.dir.join("home/state/keys").join(name);
            let path = |suffix| key.with_file_name(format!("{name}{suffix}"));
            fs::rename(path(from), path(to))?;
        }
        Ok(())
    }

    fn detached_owner(&self) -> Result<String> {
        let owner = format!("{} --json machine supervise", self.binary.display());
        let found = Command::new("/usr/bin/pgrep")
            .args(["-f", &owner])
            .output()?;
        let found = String::from_utf8(found.stdout)?;
        // On Linux the owner's child shows the same command line.
        let found: Vec<&str> = found.split_whitespace().collect();
        let mut owners = Vec::new();
        for pid in &found {
            let parent = Command::new("/bin/ps")
                .args(["-o", "ppid=", "-p", pid])
                .output()?;
            if !found.contains(&String::from_utf8(parent.stdout)?.trim()) {
                owners.push(*pid);
            }
        }
        // More than one means someone else's run: kill nothing.
        let [pid] = owners[..] else {
            return Err(format!("not exactly one owner: {owners:?}").into());
        };
        Ok(pid.to_owned())
    }

    /// Wait until the newest background command has printed `text` `times` times.
    fn wait_for_output(&mut self, text: &str, times: usize) -> Result {
        let (child, log, _) = self.background.last_mut().ok_or("nothing is running")?;
        // No time limit, as for a file that should appear.
        while fs::read_to_string(&log)?.matches(text).count() < times {
            if let Some(status) = child.try_wait()? {
                let error = fs::read_to_string(log.with_extension("err"))?;
                return Err(format!("command exited ({status}): {error}").into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    fn step(&mut self, step: &str) -> Result {
        let (shape, values) = quoted(step);
        let expanded = values
            .iter()
            .map(|value| self.expand(value))
            .collect::<Result<Vec<_>>>()?;
        let value = |i: usize| -> Result<String> { Ok(expanded[i].clone()) };
        match shape.as_str() {
            "the README's \"\" works" => {
                let lines = readme()?.select(&values[0]);
                self.readme_works(&lines)?;
            }
            "the README block with \"\" works" => {
                let readme = readme()?;
                let blocks: Vec<String> = readme
                    .blocks_with(&values[0])
                    .iter()
                    .map(|block| block.text.clone())
                    .collect();
                self.readme_works(&blocks)?;
            }
            "the README's \"\" is started" => {
                let lines = readme()?.select(&values[0]);
                let [line] = lines.as_slice() else {
                    return Err(format!("not one README command: {lines:?}").into());
                };
                let log = self
                    .dir
                    .join(format!("background-{}", self.background.len()));
                // `exec`, so that stopping the shell stops the command.
                let child = self
                    .shell(&format!("exec {line}"))?
                    .stdout(fs::File::create(&log)?)
                    .stderr(fs::File::create(log.with_extension("err"))?)
                    .spawn()?;
                self.background.push((child, log, Instant::now()));
            }
            "in the README \"\" means \"\"" => {
                let pair = (values[0].clone(), value(1)?);
                self.means.push(pair);
            }
            "the README configuration with \"\" is saved as \"\"" => {
                let readme = readme()?;
                let block = readme
                    .blocks
                    .iter()
                    .find(|block| block.language == "toml" && block.text.contains(&values[0]))
                    .ok_or("README.md has no such configuration")?;
                self.write(&value(1)?, self.filled(&block.text).as_bytes(), 0o600)?;
            }
            "the boot builder's outputs" => {
                let from = PathBuf::from(
                    std::env::var_os("TM_BDD_FIXTURES").ok_or("TM_BDD_FIXTURES is unset")?,
                )
                .join("mailbox");
                for name in ["Image", "initramfs.cpio", "boot.provenance", "fixture-app"] {
                    fs::copy(from.join(name), self.dir.join(name))?;
                }
            }
            "the run configurations are written for what was built" => self.install(0)?,
            "a developer machine" => self.developer_machine()?,
            "a built machine" => {
                self.developer_machine()?;
                self.built_machine("hello", false)?;
            }
            "a built machine from the \"\" project" => {
                self.developer_machine()?;
                let project = value(0)?;
                let source = format!("{ROOT}/tests/features/projects/{project}");
                fs::copy(format!("{source}/app.c"), self.dir.join("hello/app.c"))?;
                self.built_machine("hello", false)?;
            }
            "a machine built here" => self.built_here(false)?,
            "a machine with a typed contract built here" => self.built_here(true)?,
            "an owner config for a \"\" base" => self.builderless_owner(&format!(
                "base seal-fixture --arch {} --kernel kernel --initramfs base.cpio \
                 --provenance provenance",
                value(0)?
            ))?,
            "a \"\" typed pack in that config" => {
                self.typed_pack(&value(0)?)?;
                self.provision_pack()?;
            }
            "a built machine with a typed contract" => {
                self.developer_machine()?;
                let source = format!("{ROOT}/tests/features/projects/typed/app.c");
                fs::copy(source, self.dir.join("hello/app.c"))?;
                self.built_machine("hello", true)?;
            }
            "a built machine with a software disk" => {
                self.disk = true;
                self.developer_machine()?;
                let source = format!("{ROOT}/tests/features/projects/disk/app.c");
                fs::copy(source, self.dir.join("hello/app.c"))?;
                self.built_machine("hello", true)?;
            }
            "a built machine with a software disk from the \"\" project with \"\" MiB" => {
                self.memory = Some(value(1)?.parse()?);
                (self.disk, self.plain) = (true, true);
                self.developer_machine()?;
                let source = format!("{ROOT}/tests/features/projects/{}/app.c", value(0)?);
                fs::copy(source, self.dir.join("hello/app.c"))?;
                self.built_machine("hello", true)?;
            }
            "a machine that runs the script \"\"" => {
                (self.disk, self.script) = (true, true);
                self.developer_machine()?;
                fs::copy(self.dir.join(value(0)?), self.dir.join("owner/app"))?;
                self.built_machine("hello", true)?;
            }
            "that sealed machine is installed" => self.install(1)?,
            "the pack is not yet named in that config" => {
                let config = self.read("owner/owner-build.toml")?;
                let (unnamed, _) = config
                    .split_once("[pack_sources.typed]")
                    .ok_or("the config names no typed pack")?;
                self.write("owner/owner-build.toml", unnamed.as_bytes(), 0o600)?;
            }
            // Real signatures around a kernel that cannot boot: for refusals only.
            "a sealed machine that cannot boot" => {
                // The architecture a launch asks for, or it refuses for that alone.
                let arch = firecracker().map_or("aarch64", |_| std::env::consts::ARCH);
                self.step(&format!("an owner config for a \"{arch}\" base"))?;
                self.step(&format!("a \"{arch}\" typed pack in that config"))?;
                self.write("owner/script", b"#!/bin/sh", 0o600)?;
                self.succeed(
                    "--json package seal --program owner/script --pack typed \
                     --config owner/owner-build.toml owner/app.tinymachine",
                )?;
                self.install(1)?;
            }
            "a software disk" => {
                self.private_dir("owner")?;
                self.software_disk()?;
            }
            "a file \"\" that is not text" => self.write(&value(0)?, &[0xff], 0o600)?,
            "the init sources in \"\"" => {
                let into = value(0)?;
                self.private_dir(&into)?;
                for name in ["guest-init.c", "mailbox-app.h"] {
                    fs::copy(
                        format!("{ROOT}/tools/boot-bundle/{name}"),
                        self.dir.join(&into).join(name),
                    )?;
                }
            }
            "the project \"\" asks for \"\" MiB" => {
                let name = format!("{}/tinymachine.toml", value(0)?);
                let asked = format!("memory_mib = {}", value(1)?);
                let project = self.read(&name)?;
                assert!(project.contains("memory_mib = 128"), "{project}");
                let project = project.replace("memory_mib = 128", &asked);
                self.write(&name, project.as_bytes(), 0o600)?;
            }
            "a file \"\" containing \"\"" => {
                self.write(&value(0)?, value(1)?.as_bytes(), 0o600)?;
            }
            "a file \"\" writable by others containing \"\"" => {
                let name = value(0)?;
                self.write(&name, value(1)?.as_bytes(), 0o600)?;
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(self.dir.join(name), fs::Permissions::from_mode(0o666))?;
            }
            "a private directory \"\"" => self.private_dir(&value(0)?)?,
            "a guest archive \"\" containing \"\"" => {
                self.write(&value(0)?, &newc(&value(1)?), 0o600)?;
            }
            "I remove \"\"" => fs::remove_file(self.dir.join(value(0)?))?,
            "I copy \"\" to \"\"" => {
                fs::copy(self.dir.join(value(0)?), self.dir.join(value(1)?))?;
            }
            "I replace \"\" with \"\" in \"\"" => {
                let (from, to, path) = (value(0)?, value(1)?, value(2)?);
                let text = self.read(&path)?;
                if !text.contains(&from) {
                    return Err(format!("{path} has no {from:?}").into());
                }
                // A step is one line, so `\n` in the new text is how it adds one.
                let text = text.replace(&from, &to.replace("\\n", "\n"));
                self.write(&path, text.as_bytes(), 0o600)?;
            }
            "I add \"\" to \"\"" => {
                let path = value(1)?;
                let text = format!("{}\n{}\n", self.read(&path)?, value(0)?);
                self.write(&path, text.as_bytes(), 0o600)?;
            }
            "I change the last byte of \"\"" => {
                let path = self.dir.join(value(0)?);
                let mut bytes = fs::read(&path)?;
                *bytes.last_mut().ok_or("empty file")? ^= 1;
                fs::write(path, bytes)?;
            }
            "I save the SHA-384 of \"\" as \"\"" => {
                let digest = self.digest(&value(0)?)?;
                let name = value(1)?;
                self.vars.insert(name, digest);
            }
            "I save the base digest of \"\" as \"\"" => {
                let digest = self.base_digest(&value(0)?)?;
                self.vars.insert(value(1)?, digest);
            }
            "I save \"\" as \"\"" => {
                let (pointer, name) = (value(0)?, value(1)?);
                self.save(&pointer, &name)?;
            }
            "I run \"\"" => {
                let args = self.args(&values[0])?;
                self.run(&args)?;
            }
            "I run \"\" as \"\"" => {
                let args = self.args(&values[0])?;
                let mut command = self.command(&args);
                command.env("TINYMACHINES_SENDER", value(1)?);
                self.last = Some(command.stdin(Stdio::null()).output()?);
            }
            "I run \"\" with \"\" set to \"\"" => {
                let args = self.args(&values[0])?;
                let mut command = self.command(&args);
                command.env(value(1)?, value(2)?);
                self.last = Some(command.stdin(Stdio::null()).output()?);
            }
            // Only macOS can do this without privileges; its scenarios say so.
            "I run \"\" with the network cut" => {
                let mut command = Command::new("/usr/bin/sandbox-exec");
                command
                    .args([
                        "-p",
                        "(version 1)(allow default)(deny network-outbound (remote ip))",
                    ])
                    .arg(&self.binary)
                    .args(self.args(&values[0])?)
                    .current_dir(&self.dir)
                    .env("TINYMACHINES_HOME", self.dir.join("home"));
                self.last = Some(command.stdin(Stdio::null()).output()?);
            }
            "there is no \"\"" => {
                if self.dir.join(value(0)?).exists() {
                    return Err(format!("{} is there", values[0]).into());
                }
            }
            "I let others read \"\"" => {
                use std::os::unix::fs::PermissionsExt as _;
                let path = self.dir.join(value(0)?);
                fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
            }
            "I pipe \"\" into \"\"" => {
                let input = fs::File::open(self.dir.join(value(0)?))?;
                let args = self.args(&values[1])?;
                self.last = Some(self.command(&args).stdin(input).output()?);
            }
            "I read \"\" bytes from \"\" and stop" => {
                let mut prefix = vec![0; value(0)?.parse()?];
                let args = self.args(&values[1])?;
                let mut child = self
                    .command(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                // Dropped at the end of this statement: the reader is gone.
                let read = child
                    .stdout
                    .take()
                    .ok_or("no pipe")?
                    .read_exact(&mut prefix);
                let mut output = child.wait_with_output()?;
                read?;
                output.stdout = prefix;
                self.last = Some(output);
            }
            "I start \"\"" => {
                let args = self.args(&values[0])?;
                let log = self
                    .dir
                    .join(format!("background-{}", self.background.len()));
                let mut command = self.command(&args);
                command
                    .stdin(Stdio::null())
                    .stdout(fs::File::create(&log)?)
                    .stderr(fs::File::create(log.with_extension("err"))?);
                let started = Instant::now();
                let child = command.spawn()?;
                self.background.push((child, log, started));
            }
            "it prints \"\" \"\" times" => {
                self.wait_for_output(&value(0)?, value(1)?.parse()?)?;
            }
            "the background command is refused" => {
                if self.join_background()? {
                    return Err("expected the background command to be refused".into());
                }
            }
            "it reports \"\" \"\" times" => {
                let status = format!("\"status\":\"{}\"", value(0)?);
                self.wait_for_output(&status, value(1)?.parse()?)?;
            }
            "I kill it" => {
                let (child, _, _) = self.background.last_mut().ok_or("nothing is running")?;
                child.kill()?;
                self.join_background()?;
            }
            "I set aside this host's sender key" => self.move_sender_key("", ".kept")?,
            "I put back this host's sender key" => self.move_sender_key(".kept", "")?,
            "I kill the owner of the detached run" => kill(&[self.detached_owner()?])?,
            // The owner stays alive and has to account for what it lost.
            "I kill the virtual machine of the detached run" => {
                let table = Command::new("/bin/ps")
                    .args(["-ax", "-o", "pid=", "-o", "ppid="])
                    .output()?;
                let table = String::from_utf8(table.stdout)?;
                let mut tree = vec![self.detached_owner()?];
                for next in 0.. {
                    let Some(parent) = tree.get(next).cloned() else {
                        break;
                    };
                    tree.extend(table.lines().filter_map(|line| {
                        let (pid, ppid) = line.trim().split_once(' ')?;
                        (ppid.trim() == parent).then(|| pid.to_owned())
                    }));
                }
                if tree.len() == 1 {
                    return Err("the owner has no virtual machine process".into());
                }
                kill(&tree[1..])?;
            }
            "no process or socket of it is left" => {
                // What it started ends by itself once it is gone, but not at once.
                let mut left = String::new();
                for _ in 0..500 {
                    let running = Command::new("/usr/bin/pgrep")
                        .arg("-f")
                        // Both the binary and the names it serves are in here.
                        .arg(self.dir.parent().ok_or("no parent directory")?)
                        .output()?;
                    let names = fs::read_dir(self.dir.join("home/state/warm"))?.count();
                    // The log it kept for a launch that never came: still all zeros.
                    let logs = fs::read_dir(self.dir.join("home/state/evidence"))?
                        .filter_map(|entry| {
                            fs::read(entry.ok()?.path().join("audit/journal.audit")).ok()
                        })
                        .filter(|log| log.iter().all(|byte| *byte == 0))
                        .count();
                    left = String::from_utf8(running.stdout)?;
                    if left.is_empty() && names == 0 && logs == 0 {
                        return Ok(());
                    }
                    left = format!("{names} names, {logs} empty logs, processes {left}");
                    std::thread::sleep(Duration::from_millis(10));
                }
                return Err(left.into());
            }
            "it succeeds" => {
                if !self.last()?.status.success() {
                    return Err("expected success".into());
                }
            }
            "it is refused" => {
                if self.last()?.status.success() {
                    return Err("expected a refusal".into());
                }
            }
            "it exits with status \"\"" => {
                let found = self.last()?.status.code();
                if found != Some(value(0)?.parse()?) {
                    return Err(format!("exit status {found:?}").into());
                }
            }
            "the standard output is the same as \"\"" => {
                let expected = fs::read(self.dir.join(value(0)?))?;
                if self.last()?.stdout != expected {
                    return Err("standard output differs".into());
                }
            }
            "the output contains \"\"" => {
                if !self.text().contains(&value(0)?) {
                    return Err(format!("output lacks {:?}", value(0)?).into());
                }
            }
            "the output does not contain \"\"" => {
                if self.text().contains(&value(0)?) {
                    return Err(format!("output has {:?}", value(0)?).into());
                }
            }
            "the field \"\" is \"\"" => {
                let (pointer, expected) = (value(0)?, value(1)?);
                self.save(&pointer, "field")?;
                let found = self.vars.remove("field").unwrap_or_default();
                if found != expected {
                    return Err(format!("{pointer} is {found}, not {expected}").into());
                }
            }
            "the field \"\" is \"\" bytes long" => {
                let (pointer, expected) = (value(0)?, value(1)?.parse::<usize>()?);
                self.save(&pointer, "field")?;
                let found = self.vars.remove("field").unwrap_or_default().len();
                if found != expected {
                    return Err(format!("{pointer} is {found} bytes, not {expected}").into());
                }
            }
            "the application's clock was current" => {
                // It printed its time on stderr during the run just finished.
                self.save("stderr", "clock")?;
                let clock: u64 = self.vars.remove("clock").unwrap_or_default().parse()?;
                let now = SystemTime::now();
                let before = (now - self.took).duration_since(UNIX_EPOCH)?.as_secs();
                if !(before..=now.duration_since(UNIX_EPOCH)?.as_secs()).contains(&clock) {
                    return Err(format!("guest clock {clock} is not from this run").into());
                }
            }
            "it finishes within \"\" ms" => {
                if self.trace_launch {
                    let output = String::from_utf8_lossy(&self.last()?.stderr);
                    let mut phases = output
                        .lines()
                        .filter(|line| line.contains("operation timing elapsed_us="))
                        .peekable();
                    if phases.peek().is_none() {
                        return Err("launch trace emitted no CLI phase timings".into());
                    }
                    for phase in phases {
                        println!("      {phase}");
                    }
                }
                timing(
                    "full run-to-confirmed-stop",
                    self.took,
                    Duration::from_millis(value(0)?.parse()?),
                    std::env::var_os("TM_BDD_TIMING").is_some(),
                )?;
            }
            _ => return Err(format!("unknown step: {step}").into()),
        }
        Ok(())
    }
}

fn readme() -> Result<Readme> {
    Ok(Readme::parse(&fs::read_to_string(format!(
        "{ROOT}/README.md"
    ))?))
}

fn kill(pids: &[String]) -> Result {
    let killed = Command::new("/bin/kill").arg("-KILL").args(pids).status()?;
    if !killed.success() {
        return Err(format!("could not kill {pids:?}").into());
    }
    Ok(())
}

/// A `newc` cpio archive holding one regular file and its parent directories.
fn newc(path: &str) -> Vec<u8> {
    let parents = path
        .match_indices('/')
        .map(|(end, _)| (&path[..end], 0o040_755, b"".as_slice()));
    let entries = parents.chain([
        (path, 0o100_755, b"added\n".as_slice()),
        ("TRAILER!!!", 0, b"".as_slice()),
    ]);
    let mut archive = Vec::new();
    for (inode, (name, mode, body)) in entries.enumerate() {
        let size = body.len() as u32;
        let length = name.len() as u32 + 1;
        archive.extend_from_slice(b"070701");
        for field in [inode as u32, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, length, 0] {
            archive.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        archive.extend_from_slice(name.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(body);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}

/// The binary under test. Hypervisor access needs a signed copy on macOS.
fn binary(dir: &Path) -> Result<PathBuf> {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_tinymachine"));
    if !cfg!(target_os = "macos") {
        return Ok(built);
    }
    let signed = dir.join("tinymachine");
    fs::copy(built, &signed)?;
    let status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(format!("{ROOT}/crates/tm-vmm/examples/hvf.entitlements"))
        .arg(&signed)
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(signed)
    } else {
        Err("codesign failed".into())
    }
}

/// Every command that does something and its options, as the binary's own help
/// lists them. `--help` and `--json` belong to every command, so to none.
fn commands(binary: &Path, prefix: &[String], found: &mut BTreeMap<String, Vec<String>>) -> Result {
    let help = Command::new(binary).args(prefix).arg("--help").output()?;
    let help = String::from_utf8(help.stdout)?;
    let mut listing = false;
    let mut subcommands = Vec::new();
    let mut options = Vec::new();
    for line in help.lines() {
        if line.trim_start().starts_with('-') {
            options.extend(
                line.split_whitespace()
                    .take(2)
                    .find(|word| word.starts_with("--"))
                    .filter(|option| !["--help", "--json"].contains(option))
                    .map(String::from),
            );
        }
        match line {
            "Commands:" | "Advanced commands:" => listing = true,
            _ if !line.starts_with("  ") => listing = false,
            _ if listing && !line.starts_with("   ") => {
                subcommands.extend(line.split_whitespace().next().map(String::from));
            }
            _ => {}
        }
    }
    if subcommands.is_empty() {
        found.insert(prefix.join(" "), options);
    }
    for name in subcommands {
        let mut next = prefix.to_vec();
        next.push(name);
        commands(binary, &next, found)?;
    }
    Ok(())
}

/// Each command, and each `command --option`, that a scenario exercises, and
/// whether it expects success.
fn covered(
    scenarios: &[Scenario],
    commands: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<(String, bool)> {
    let mut covered = BTreeSet::new();
    for scenario in scenarios {
        let mut last = Vec::new();
        let mut started = Vec::new();
        for step in &scenario.steps {
            let (shape, values) = quoted(step);
            let used = |line: &str| {
                let line = line.trim_start_matches("--json ");
                let command = commands
                    .keys()
                    .filter(|command| {
                        line.strip_prefix(command.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
                    })
                    .max_by_key(|command| command.len());
                command.map_or_else(Vec::new, |command| {
                    let options = line
                        .split_whitespace()
                        .filter(|word| word.starts_with("--"));
                    std::iter::once(command.clone())
                        .chain(options.map(|option| format!("{command} {option}")))
                        .collect()
                })
            };
            match shape.as_str() {
                "I run \"\"" | "I run \"\" as \"\"" => last = used(&values[0]),
                // These name something else first.
                "I pipe \"\" into \"\"" | "I read \"\" bytes from \"\" and stop" => {
                    last = used(&values[1]);
                }
                "I start \"\"" => started = used(&values[0]),
                // It runs until it is stopped, so working is all it can do.
                "it reports \"\" \"\" times" => {
                    covered.extend(started.iter().cloned().map(|used| (used, true)));
                }
                "it succeeds" => covered.extend(last.iter().cloned().map(|used| (used, true))),
                "it is refused" => covered.extend(last.iter().cloned().map(|used| (used, false))),
                _ => {}
            }
        }
    }
    covered
}

#[test]
fn every_command_behaves_as_its_scenarios_say() -> Result {
    // Short, so that a Unix socket path fits.
    let base = fs::canonicalize("/tmp")?.join(format!("tmbdd-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    let result = run_all(&base);
    let _ = fs::remove_dir_all(&base);
    result
}

fn run_all(base: &Path) -> Result {
    let trace_launch = std::env::var_os("TM_BDD_LAUNCH_TRACE").is_some();
    if trace_launch && std::env::var_os("TM_BDD_TIMING").is_some() {
        return Err("run TM_BDD_LAUNCH_TRACE separately from TM_BDD_TIMING".into());
    }
    let launch_budget_ms =
        launch_budget_ms(std::env::var_os("TM_BDD_LAUNCH_BUDGET_MS").as_deref())?;
    println!("BDD launch budget: {launch_budget_ms} ms (test-only; no production timeout)");
    let binary = binary(base)?;
    let scenarios = scenarios()?;
    let mut commands_found = BTreeMap::new();
    commands(&binary, &[], &mut commands_found)?;

    let covered = covered(&scenarios, &commands_found);
    let readme = fs::read_to_string(format!("{ROOT}/README.md"))?;
    let mut problems = Vec::new();
    let (mut lines, mut blocks) = (Vec::new(), Vec::new());
    for step in scenarios.iter().flat_map(|scenario| &scenario.steps) {
        let (shape, mut values) = quoted(step);
        match shape.as_str() {
            "the README's \"\" works" | "the README's \"\" is started" => {
                lines.append(&mut values);
            }
            "the README block with \"\" works" => blocks.append(&mut values),
            _ => {}
        }
    }
    for command in Readme::parse(&readme).unrun(&lines, &blocks) {
        problems.push(format!("no scenario runs README.md's `{command}`"));
    }
    for (command, options) in &commands_found {
        for (success, kind) in [(true, "succeeding"), (false, "refused")] {
            if !covered.contains(&(command.clone(), success)) {
                problems.push(format!("no {kind} scenario for `{command}`"));
            }
        }
        for option in options {
            if !covered.contains(&(format!("{command} {option}"), true)) {
                problems.push(format!("no succeeding scenario for `{command} {option}`"));
            }
        }
        if !readme.contains(&format!("`tinymachine {command}")) {
            problems.push(format!("README.md does not list `tinymachine {command}`"));
        }
    }

    let fixtures = std::env::var_os("TM_BDD_FIXTURES").is_some();
    let vm = fixtures
        && (cfg!(all(target_os = "macos", target_arch = "aarch64")) || firecracker().is_some());
    if std::env::var_os("TM_BDD_REQUIRE_VM").is_some() && !vm {
        return Err(
            "TM_BDD_FIXTURES or TM_FIRECRACKER is unset, so no VM scenario could run".into(),
        );
    }
    if vm && cfg!(target_os = "linux") {
        println!("Linux: machines are sealed by this harness; `build` is not exercised");
    }
    let image_config = std::env::var("TM_BDD_IMAGES").ok();
    let only = std::env::var("TM_BDD_ONLY").unwrap_or_default();
    let (mut passed, mut skipped) = (0, 0);
    for (number, scenario) in scenarios.iter().enumerate() {
        let tagged = |tag: &str| scenario.tags.iter().any(|t| t == tag);
        let reason = if !scenario.name.contains(&only) {
            Some("filtered by TM_BDD_ONLY")
        } else if tagged("@slow") && std::env::var_os("TM_BDD_SLOW").is_none() {
            Some("takes hours; TM_BDD_SLOW is unset")
        } else if tagged("@vm") && !vm {
            Some("boots a VM; no fixtures for this host")
        } else if tagged("@images") && image_config.is_none() {
            Some("pulls public images; run `just images`")
        } else if tagged("@builder") && !cfg!(target_os = "macos") {
            Some("needs the Apple Silicon builder")
        } else if tagged("@macos") && !cfg!(target_os = "macos") {
            Some("needs macOS")
        } else if tagged("@linux") && !cfg!(target_os = "linux") {
            Some("needs Linux")
        } else {
            None
        };
        if let Some(reason) = reason {
            if scenario.name.contains(&only) {
                println!("  skipped: {} ({reason})", scenario.name);
            }
            skipped += 1;
            continue;
        }
        let dir = base.join(number.to_string());
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut world = World {
            means: Vec::new(),
            dir: dir.clone(),
            binary: binary.clone(),
            vars: BTreeMap::from([
                ("launch_budget_ms".into(), launch_budget_ms.to_string()),
                ("arch".into(), std::env::consts::ARCH.into()),
                ("firecracker".into(), firecracker_flag()?),
                // Nothing where HVF needs no selection.
                (
                    "vmm".into(),
                    match firecracker_flag()?.as_str() {
                        "" => String::new(),
                        pin => format!("--firecracker {pin}"),
                    },
                ),
                (
                    "image_config".into(),
                    image_config.clone().unwrap_or_default(),
                ),
                ("root".into(), ROOT.into()),
                ("dir".into(), dir.display().to_string()),
                (
                    "fixtures".into(),
                    std::env::var("TM_BDD_FIXTURES").unwrap_or_default(),
                ),
            ]),
            last: None,
            took: Duration::ZERO,
            trace_launch: trace_launch && tagged("@launch-trace"),
            background: Vec::new(),
            disk: false,
            script: false,
            plain: false,
            memory: None,
        };
        // Linux seals the machine itself, so say which scenarios never ran `build`.
        let sealed = cfg!(target_os = "linux")
            && scenario
                .steps
                .iter()
                .any(|step| step.contains("a built machine") || step.contains("built here"));
        let note = if sealed { " (without `build`)" } else { "" };
        println!("  {}{note}", scenario.name);
        for step in &scenario.steps {
            if let Err(error) = world.step(step) {
                problems.push(format!(
                    "{}\n    at: {step}\n    {error}\n    output: {}",
                    scenario.name,
                    world.text()
                ));
                break;
            }
        }
        passed += 1;
    }
    println!(
        "{} commands; {passed} scenarios ran, {skipped} skipped",
        commands_found.len()
    );
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

#[cfg(test)]
mod harness_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt as _;

    fn world(name: &str) -> Result<World> {
        // A short relative path fits Unix sockets, even in a deeply nested checkout.
        let dir = PathBuf::from(format!("target/tmbdd-{}-{name}", std::process::id()));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(World {
            dir,
            binary: PathBuf::from("/usr/bin/true"),
            vars: BTreeMap::new(),
            last: None,
            took: Duration::ZERO,
            trace_launch: false,
            background: Vec::new(),
            disk: false,
            script: false,
            means: Vec::new(),
            plain: false,
            memory: None,
        })
    }

    #[test]
    fn launch_budget_defaults_and_parses_approved_milliseconds() -> Result {
        assert_eq!(launch_budget_ms(None)?, 300);
        for budget in [300, 500] {
            assert_eq!(
                launch_budget_ms(Some(OsStr::new(&budget.to_string())))?,
                budget
            );
        }
        Ok(())
    }

    #[test]
    fn launch_budget_rejects_invalid_and_non_unicode_overrides() {
        for input in [
            "",
            "0",
            "-1",
            "1",
            "301",
            "9999",
            "+500",
            "0500",
            "300.5",
            "300ms",
            " 500",
            "500 ",
            "abc",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            let error = launch_budget_ms(Some(OsStr::new(input))).expect_err(input);
            assert!(
                error.to_string().contains("TM_BDD_LAUNCH_BUDGET_MS"),
                "{error}"
            );
        }
        assert!(launch_budget_ms(Some(OsStr::from_bytes(b"\xff"))).is_err());
    }

    #[test]
    fn launch_budget_reaches_the_timing_step() -> Result {
        let mut world = world("launch-budget")?;
        for budget in [300, 500] {
            world
                .vars
                .insert("launch_budget_ms".into(), budget.to_string());
            world.step("it finishes within \"${launch_budget_ms}\" ms")?;
        }
        Ok(())
    }

    #[test]
    fn launch_trace_step_requires_a_cli_timing_event() -> Result {
        let mut world = world("launch-trace")?;
        world.trace_launch = true;
        let step = "it finishes within \"500\" ms";
        let mut output = world.command(&[]).output()?;
        output.stderr = b"guest stderr\n".to_vec();
        world.last = Some(output);
        assert_eq!(
            world.step(step).expect_err("missing trace").to_string(),
            "launch trace emitted no CLI phase timings"
        );

        let path = world.dir.join("trace");
        let file = fs::File::create(&path)?;
        let subscriber = tm_telemetry::local(
            move || file.try_clone().expect("clone trace file"),
            tracing::Level::DEBUG,
        );
        tracing::subscriber::with_default(subscriber, || {
            tm_telemetry::timed!("launch.wait_ready", || Ok::<_, ()>(()))
        })
        .expect("fixture operation succeeds");
        world.last.as_mut().expect("command output").stderr = fs::read(path)?;
        world.step(step)
    }

    #[test]
    fn timing_enforces_a_strict_full_precision_boundary() {
        for budget in [300, 500].map(Duration::from_millis) {
            for (took, passes) in [
                (budget - Duration::from_nanos(1), true),
                (budget, false),
                (budget + Duration::from_nanos(1), false),
                (budget + Duration::from_micros(999), false),
            ] {
                assert_eq!(
                    timing("test readiness", took, budget, true).is_ok(),
                    passes,
                    "sample {took:?}, budget {budget:?}"
                );
            }
            assert!(timing("test readiness", budget * 2, budget, false).is_ok());
            assert_eq!(
                timing("test readiness", Duration::from_millis(424), budget, true).is_ok(),
                budget == Duration::from_millis(500)
            );
        }
    }
}
