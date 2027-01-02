//! The installer, run with stand-ins for `uname`, `curl` and `sudo`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type Test = Result<(), Box<dyn std::error::Error>>;

const TARGETS: [&str; 5] = [
    "aarch64-macos",
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-linux-fips",
    "aarch64-linux-fips",
];

const MAC: &str = "Darwin arm64";
const LINUX: &str = "Linux x86_64";

struct Sandbox {
    root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.bin_dir(), fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn tool(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools/install")
        .join(name)
}

/// A stand-in program: it logs its arguments and says which file it is.
fn program(target: &str) -> String {
    let suffix = if target.ends_with("-fips") {
        " (fips)"
    } else {
        ""
    };
    format!(
        "#!/bin/sh\n# {target}\necho \"program $*\" >>\"$LOG\"\ncase $1 in\n\
         --version) echo 'tinymachine 1.2.3{suffix}' ;;\n\
         doctor) exit \"${{DOCTOR:-0}}\" ;;\nesac\n"
    )
}

impl Sandbox {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("tm-install-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["release", "path", "tmp"] {
            fs::create_dir_all(root.join(dir))?;
        }
        let sandbox = Self { root };
        for target in TARGETS {
            let file = sandbox.root.join(format!("release/tinymachine-{target}"));
            write(&file, &program(target), 0o644)?;
        }
        for (name, body) in [
            (
                "uname",
                "case $1 in -s) echo \"${HOST% *}\" ;; -m) echo \"${HOST#* }\" ;; esac",
            ),
            (
                "curl",
                "echo \"curl $*\" >>\"$LOG\"\n\
                 while [ $# -gt 1 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n\
                 file=\"$SERVE/${1##*/}\"\n\
                 if [ -n \"${CURL_FAILS:-}\" ]; then head -c 10 \"$file\" >\"$out\"; exit 22; fi\n\
                 cp \"$file\" \"$out\"",
            ),
            (
                "sudo",
                "echo \"sudo $*\" >>\"$LOG\"\n\
                 [ -n \"${SUDO_FAILS:-}\" ] && exit 1\n\
                 chmod u+w \"$BIN_DIR\"\n\"$@\"",
            ),
            ("id", "echo \"${ID:-0}\""),
            (
                "apparmor_parser",
                "echo \"apparmor_parser $*\" >>\"$LOG\"\nexit \"${PARSER:-0}\"",
            ),
        ] {
            let path = sandbox.root.join("path").join(name);
            write(&path, &format!("#!/bin/sh\n{body}\n"), 0o755)?;
        }
        sandbox.stamp()?;
        Ok(sandbox)
    }

    fn bin_dir(&self) -> PathBuf {
        self.root.join("usr/bin")
    }

    fn installed(&self) -> PathBuf {
        self.bin_dir().join("tinymachine")
    }

    /// Stamp the real template, then move the directory it installs to.
    fn stamp(&self) -> Test {
        let output = Command::new("sh")
            .arg(tool("stamp.sh"))
            .arg("1.2.3")
            .arg(self.root.join("release"))
            .output()?;
        assert!(output.status.success(), "{}", text(&output));
        let script = String::from_utf8(output.stdout)?;
        let mut script = script;
        for (name, real, stand_in) in [
            ("bin_dir", "/usr/local/bin", self.bin_dir()),
            (
                "restricted",
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                self.root.join("restricted"),
            ),
            (
                "unconfined",
                "/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined",
                self.root.join("unconfined"),
            ),
            (
                "profile",
                "/etc/apparmor.d/tinymachine",
                self.root.join("profile"),
            ),
            ("tty", "/dev/tty", self.root.join("tty")),
        ] {
            let line = format!("{name}={real}\n");
            assert_eq!(script.matches(&line).count(), 1, "{name}");
            script = script.replace(&line, &format!("{name}={}\n", stand_in.display()));
        }
        fs::write(self.root.join("install.sh"), script)?;
        Ok(())
    }

    fn run(&self, host: &str, args: &[&str], env: &[(&str, &str)]) -> std::io::Result<Output> {
        let path = format!("{}:/usr/bin:/bin", self.root.join("path").display());
        Command::new("sh")
            .arg(self.root.join("install.sh"))
            .args(args)
            .env_clear()
            .env("PATH", path)
            .env("HOST", host)
            .env("TMPDIR", self.root.join("tmp"))
            .env("SERVE", self.root.join("release"))
            .env("LOG", self.root.join("log"))
            .env("BIN_DIR", self.bin_dir())
            .envs(env.iter().copied())
            .output()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.root.join("log")).unwrap_or_default()
    }

    /// An earlier install, in a directory this user can write.
    fn install_old(&self, text: &str) -> std::io::Result<()> {
        fs::create_dir_all(self.bin_dir())?;
        write(&self.installed(), text, 0o755)
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn installs_the_file_for_each_system() -> Test {
    for (host, target) in [
        (MAC, "aarch64-macos"),
        (LINUX, "x86_64-linux"),
        ("Linux aarch64", "aarch64-linux"),
    ] {
        let sandbox = Sandbox::new(target)?;
        let output = sandbox.run(host, &[], &[])?;
        assert!(output.status.success(), "{}", text(&output));
        assert_eq!(fs::read_to_string(sandbox.installed())?, program(target));
        let mode = fs::metadata(sandbox.installed())?.permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(sandbox.log().contains("program doctor"));
        assert!(
            sandbox
                .log()
                .contains(&format!("releases/download/v1.2.3/tinymachine-{target}"))
        );
        assert!(
            String::from_utf8(output.stdout)?
                .ends_with("tinymachine machine run python:3.12-slim\n")
        );
    }
    Ok(())
}

#[test]
fn creates_the_directory() -> Test {
    let sandbox = Sandbox::new("creates")?;
    assert!(!sandbox.bin_dir().exists());
    assert!(sandbox.run(MAC, &[], &[])?.status.success());
    assert!(sandbox.installed().exists());
    assert!(!sandbox.log().contains("sudo"));
    Ok(())
}

#[test]
fn refuses_another_system() -> Test {
    let sandbox = Sandbox::new("system")?;
    let output = sandbox.run("Darwin x86_64", &[], &[])?;
    assert!(!output.status.success());
    assert!(text(&output).contains("Darwin x86_64"));
    assert!(!sandbox.log().contains("curl"));
    Ok(())
}

#[test]
fn refuses_a_changed_file() -> Test {
    let sandbox = Sandbox::new("changed")?;
    sandbox.install_old("old")?;
    fs::write(
        sandbox.root.join("release/tinymachine-x86_64-linux"),
        "#!/bin/sh\nexit 0\n",
    )?;
    let output = sandbox.run(LINUX, &[], &[])?;
    assert!(!output.status.success(), "{}", text(&output));
    assert_eq!(fs::read_to_string(sandbox.installed())?, "old");
    Ok(())
}

#[test]
fn refuses_a_failed_download() -> Test {
    let sandbox = Sandbox::new("download")?;
    sandbox.install_old("old")?;
    let output = sandbox.run(LINUX, &[], &[("CURL_FAILS", "1")])?;
    assert!(!output.status.success());
    assert!(text(&output).contains("cannot download"));
    assert_eq!(fs::read_to_string(sandbox.installed())?, "old");
    assert_eq!(fs::read_dir(sandbox.root.join("tmp"))?.count(), 0);
    Ok(())
}

#[test]
fn a_cut_off_script_does_nothing() -> Test {
    let sandbox = Sandbox::new("cut")?;
    let path = sandbox.root.join("install.sh");
    let script = fs::read_to_string(&path)?;
    let call = script.trim_end().rfind('\n').ok_or("one line")? + 1;
    // Cut anywhere in the last line: a lone `main` would drop `--fips`.
    for end in call..script.len() - 1 {
        fs::write(&path, &script[..end])?;
        sandbox.run(LINUX, &["--fips"], &[])?;
        assert_eq!(sandbox.log(), "", "{:?}", &script[call..end]);
        assert!(!sandbox.bin_dir().exists());
    }
    Ok(())
}

#[test]
fn a_strict_umask_still_installs_for_everyone() -> Test {
    let sandbox = Sandbox::new("umask")?;
    let path = sandbox.root.join("install.sh");
    let script = fs::read_to_string(&path)?;
    fs::write(
        &path,
        script.replacen("set -eu\n", "set -eu\numask 077\n", 1),
    )?;
    assert!(sandbox.run(MAC, &[], &[])?.status.success());
    let mode = fs::metadata(sandbox.bin_dir())?.permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
    Ok(())
}

#[test]
fn says_so_before_sudo() -> Test {
    let sandbox = Sandbox::new("sudo")?;
    fs::create_dir_all(sandbox.bin_dir())?;
    fs::set_permissions(sandbox.bin_dir(), fs::Permissions::from_mode(0o555))?;
    let output = sandbox.run(MAC, &[], &[])?;
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("needs sudo"));
    assert!(sandbox.log().contains("sudo "));
    assert!(sandbox.installed().exists());
    Ok(())
}

#[test]
fn a_refused_sudo_leaves_nothing() -> Test {
    let sandbox = Sandbox::new("no-sudo")?;
    fs::create_dir_all(sandbox.bin_dir())?;
    fs::set_permissions(sandbox.bin_dir(), fs::Permissions::from_mode(0o555))?;
    let output = sandbox.run(MAC, &[], &[("SUDO_FAILS", "1")])?;
    assert!(!output.status.success());
    assert_eq!(fs::read_dir(sandbox.bin_dir())?.count(), 0);
    Ok(())
}

#[test]
fn a_doctor_refusal_keeps_the_program() -> Test {
    let sandbox = Sandbox::new("doctor")?;
    let output = sandbox.run(MAC, &[], &[("DOCTOR", "1")])?;
    assert_eq!(output.status.code(), Some(1));
    assert!(sandbox.installed().exists());
    assert!(!text(&output).contains("python:3.12-slim"));
    Ok(())
}

#[test]
fn fips_installs_the_fips_file() -> Test {
    for (host, target) in [
        (LINUX, "x86_64-linux-fips"),
        ("Linux aarch64", "aarch64-linux-fips"),
    ] {
        let sandbox = Sandbox::new(target)?;
        // Twice: a FIPS install is upgraded with the same command.
        for _ in 0..2 {
            let output = sandbox.run(host, &["--fips"], &[])?;
            assert!(output.status.success(), "{}", text(&output));
        }
        assert_eq!(fs::read_to_string(sandbox.installed())?, program(target));
    }
    Ok(())
}

#[test]
fn refused_before_any_download() -> Test {
    for (name, host, args, said) in [
        ("mac-fips", MAC, "--fips", "Linux only"),
        ("argument", LINUX, "--fisp", "--fisp"),
    ] {
        let sandbox = Sandbox::new(name)?;
        let output = sandbox.run(host, &[args], &[])?;
        assert!(!output.status.success());
        assert!(text(&output).contains(said), "{}", text(&output));
        assert!(!sandbox.log().contains("curl"));
    }
    Ok(())
}

#[test]
fn a_fips_install_is_not_replaced_without_fips() -> Test {
    let sandbox = Sandbox::new("keeps-fips")?;
    let old = program("x86_64-linux-fips");
    sandbox.install_old(&old)?;
    let output = sandbox.run(LINUX, &[], &[])?;
    assert!(!output.status.success());
    assert!(text(&output).contains("--fips"));
    assert!(!sandbox.log().contains("curl"));
    assert_eq!(fs::read_to_string(sandbox.installed())?, old);
    Ok(())
}

#[test]
fn stamp_refuses_a_missing_file() -> Test {
    let sandbox = Sandbox::new("stamp")?;
    fs::remove_file(sandbox.root.join("release/tinymachine-aarch64-linux-fips"))?;
    let output = Command::new("sh")
        .arg(tool("stamp.sh"))
        .arg("1.2.3")
        .arg(sandbox.root.join("release"))
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(text(&output).contains("tinymachine-aarch64-linux-fips"));
    Ok(())
}

/// A host that restricts user namespaces, where `doctor` fails until the
/// profile is in.
fn restricted(name: &str, answer: Option<&str>) -> Result<Sandbox, Box<dyn std::error::Error>> {
    let sandbox = Sandbox::new(name)?;
    fs::write(sandbox.root.join("restricted"), "1\n")?;
    if let Some(answer) = answer {
        fs::write(sandbox.root.join("tty"), answer)?;
    }
    Ok(sandbox)
}

const REFUSED: (&str, &str) = ("DOCTOR", "1");

#[test]
fn offers_the_profile_and_installs_it_on_yes() -> Test {
    let sandbox = restricted("profile-yes", Some("y\n"))?;
    let output = sandbox.run(LINUX, &[], &[REFUSED])?;
    assert!(text(&output).contains("any local user create user namespaces"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/apparmor/tinymachine");
    assert_eq!(
        fs::read_to_string(sandbox.root.join("profile"))?,
        fs::read_to_string(shipped)?
    );
    assert!(sandbox.log().contains("apparmor_parser -r "));
    // `doctor` runs again; the stand-in still refuses.
    assert_eq!(sandbox.log().matches("program doctor").count(), 2);
    assert_eq!(output.status.code(), Some(1));
    Ok(())
}

#[test]
fn no_answer_changes_nothing() -> Test {
    for (name, answer) in [("profile-no", Some("n\n")), ("profile-no-tty", None)] {
        let sandbox = restricted(name, answer)?;
        let output = sandbox.run(LINUX, &[], &[REFUSED])?;
        assert_eq!(output.status.code(), Some(1));
        let said = text(&output);
        assert!(said.contains("sudo install -m 0644 tinymachine "), "{said}");
        assert!(said.contains("sudo apparmor_parser -r "), "{said}");
        assert!(!sandbox.root.join("profile").exists());
        assert!(!sandbox.log().contains("apparmor_parser"));
    }
    Ok(())
}

#[test]
fn no_offer_where_it_would_not_be_safe_or_useful() -> Test {
    let unconfined = restricted("profile-unconfined", Some("y\n"))?;
    fs::write(unconfined.root.join("unconfined"), "1\n")?;
    let macos = restricted("profile-macos", Some("y\n"))?;
    let present = restricted("profile-present", Some("y\n"))?;
    fs::write(present.root.join("profile"), "kept")?;
    // The profile trusts its path, so that path must be root's.
    let writable = restricted("profile-writable", Some("y\n"))?;
    for (sandbox, host, uid) in [
        (&unconfined, LINUX, "0"),
        (&macos, MAC, "0"),
        (&present, LINUX, "0"),
        (&writable, LINUX, "1000"),
    ] {
        let output = sandbox.run(host, &[], &[REFUSED, ("ID", uid)])?;
        assert_eq!(output.status.code(), Some(1));
        assert!(
            !sandbox.log().contains("apparmor_parser"),
            "{}",
            text(&output)
        );
    }
    assert_eq!(fs::read_to_string(present.root.join("profile"))?, "kept");
    Ok(())
}

#[test]
fn a_profile_that_will_not_load_is_removed() -> Test {
    let sandbox = restricted("profile-broken", Some("y\n"))?;
    let output = sandbox.run(LINUX, &[], &[REFUSED, ("PARSER", "1")])?;
    assert_eq!(output.status.code(), Some(1));
    // Left in place, it would not be offered again.
    assert!(!sandbox.root.join("profile").exists(), "{}", text(&output));
    assert_eq!(sandbox.log().matches("program doctor").count(), 1);
    Ok(())
}

/// Stand-ins for the programs the owner's signing script uses.
fn finishing(name: &str) -> Result<Sandbox, Box<dyn std::error::Error>> {
    let sandbox = Sandbox::new(name)?;
    for (name, body) in [
        (
            "gh",
            "echo \"gh $*\" >>\"$LOG\"\n\
             case \"$1 $2\" in\n\
             'release view') echo \"${DRAFT:-true} abc123\" ;;\n\
             'release download') while [ $# -gt 1 ]; do [ \"$1\" = -D ] && to=$2; shift; done\n\
             cp \"$SERVE\"/tinymachine-* \"$to\" ;;\n\
             'attestation verify') echo \"${SUBJECT:-${3##*/}}\"; exit \"${ATTEST:-0}\" ;;\n\
             'release upload') shift 2; mkdir -p \"$SERVE/../uploaded\"\n\
             for file; do [ -f \"$file\" ] && cp \"$file\" \"$SERVE/../uploaded\"; done ;;\n\
             esac",
        ),
        (
            "git",
            "case \"$*\" in *rev-parse*) echo \"${HEAD:-abc123}\" ;; esac",
        ),
        (
            "codesign",
            "for file; do :; done; echo '# signed' >>\"$file\"",
        ),
        ("ditto", "for file; do :; done; : >\"$file\""),
        ("xcrun", "echo \"  status: ${NOTARY:-Accepted}\""),
    ] {
        let path = sandbox.root.join("path").join(name);
        write(&path, &format!("#!/bin/sh\n{body}\n"), 0o755)?;
    }
    Ok(sandbox)
}

impl Sandbox {
    fn finish(&self, env: &[(&str, &str)]) -> std::io::Result<Output> {
        let path = format!("{}:/usr/bin:/bin", self.root.join("path").display());
        Command::new("sh")
            .arg(tool("finish-release.sh"))
            .arg("v1.2.3")
            .env_clear()
            .env("PATH", path)
            .env("TMPDIR", self.root.join("tmp"))
            .env("SERVE", self.root.join("release"))
            .env("LOG", self.root.join("log"))
            .env("TM_SIGN_IDENTITY", "Developer ID")
            .env("TM_NOTARY_PROFILE", "notary")
            .envs(env.iter().copied())
            .output()
    }
}

#[test]
fn finishes_a_draft() -> Test {
    let sandbox = finishing("finish")?;
    let output = sandbox.finish(&[])?;
    assert!(output.status.success(), "{}", text(&output));
    let uploaded = sandbox.root.join("uploaded");
    let mac = fs::read_to_string(uploaded.join("tinymachine-aarch64-macos"))?;
    assert!(mac.ends_with("# signed\n"));
    let sums = fs::read_to_string(uploaded.join("SHA256SUMS"))?;
    assert_eq!(sums.lines().count(), 5);
    // The installer pins the signed file, not the one the workflow built.
    let digest = Command::new("shasum")
        .args(["-a", "256"])
        .arg(uploaded.join("tinymachine-aarch64-macos"))
        .output()?;
    let digest = String::from_utf8(digest.stdout)?;
    let digest = digest.split(' ').next().ok_or("no digest")?;
    assert!(sums.contains(digest));
    assert!(fs::read_to_string(uploaded.join("install.sh"))?.contains(digest));
    let log = sandbox.log();
    assert_eq!(log.matches("gh attestation verify").count(), 5);
    // Only the draft's own build: no older program passes.
    assert_eq!(log.matches("--source-digest abc123").count(), 5);
    assert!(!sandbox.log().contains("--draft=false"));
    assert!(log.contains("release edit v1.2.3"));
    Ok(())
}

#[test]
fn uploads_nothing_when_anything_is_wrong() -> Test {
    for (name, wrong, said) in [
        ("finish-published", ("DRAFT", "false"), "not a draft"),
        ("finish-attestation", ("ATTEST", "1"), "not built by"),
        ("finish-notary", ("NOTARY", "Invalid"), "notar"),
        ("finish-checkout", ("HEAD", "def456"), "check out abc123"),
        // Attested, but as another platform's program.
        (
            "finish-swapped",
            ("SUBJECT", "tinymachine-x86_64-linux"),
            "attested as",
        ),
    ] {
        let sandbox = finishing(name)?;
        let output = sandbox.finish(&[wrong])?;
        assert!(!output.status.success(), "{name}");
        assert!(text(&output).contains(said), "{name}: {}", text(&output));
        assert!(!sandbox.log().contains("release upload"), "{name}");
    }
    Ok(())
}

#[test]
fn an_extra_program_blocks_the_release() -> Test {
    let sandbox = finishing("finish-extra")?;
    fs::write(sandbox.root.join("release/tinymachine-extra"), "x")?;
    let output = sandbox.finish(&[])?;
    assert!(!output.status.success());
    assert!(
        text(&output).contains("tinymachine-extra"),
        "{}",
        text(&output)
    );
    assert!(!sandbox.log().contains("release upload"));
    Ok(())
}
