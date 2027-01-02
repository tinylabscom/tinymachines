//! Cryptographic boot bundle scenarios. Test bytes here are not a bootable kernel.

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_package::{Error, PackageDigest, TrustEvidence};
use tm_runtime::boot;

const PROVIDER: &str = "boot-fixture";
const NOW: u64 = 500;
const KERNEL: &[u8] = b"kernel bytes fixture";
const INITRAMFS: &[u8] = b"initramfs bytes fixture";

fn key() -> (impl AsRef<[u8]>, String) {
    use std::fmt::Write as _;

    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate a fixture key");
    let key = pair.to_pkcs8v1().expect("serialize fixture key");
    let mut public = String::new();
    for byte in pair.public_key().as_ref() {
        write!(public, "{byte:02x}").expect("append key hex");
    }
    (key, public)
}

fn evidence(public: &str, publisher: &str) -> TrustEvidence {
    evidence_revoking(public, publisher, "")
}

fn evidence_revoking(public: &str, publisher: &str, manifest: &str) -> TrustEvidence {
    let revoked = match manifest {
        "" => String::new(),
        digest => format!("\"{digest}\""),
    };
    TrustEvidence::parse(
        format!(
            r#"version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 2
valid_from = 499
valid_until = 501
publisher = "{publisher}"
public_key = "{public}"
revoked_keys = []
revoked_manifests = [{revoked}]
"#,
        )
        .as_bytes(),
    )
    .expect("parse independent fixture trust")
}

fn bundle() -> (Vec<u8>, TrustEvidence) {
    bundle_with(|_, public| evidence(public, PROVIDER))
}

fn bundle_with(trust: impl FnOnce(&[u8], &str) -> TrustEvidence) -> (Vec<u8>, TrustEvidence) {
    let (key, public) = key();
    let bytes = boot::seal_fixture(
        KERNEL,
        INITRAMFS,
        PackageDigest::of(b"development build provenance"),
        key.as_ref(),
    )
    .expect("seal a development boot bundle");
    let trust = trust(&bytes, &public);
    (bytes, trust)
}

#[test]
fn retains_exact_boot_members_under_independent_trust() {
    let (bytes, trust) = bundle();
    // What pins a bundle covers its signed head; the head covers the images.
    let head = &bytes[..bytes.len() - KERNEL.len() - INITRAMFS.len()];
    let digest = PackageDigest::of(head);
    assert_eq!(boot::digest(&bytes), Ok(digest));
    let verified = boot::verify(&bytes, &trust, PROVIDER, &boot::dev_guest_target(), NOW, 2)
        .expect("accept enrolled signed boot inputs");
    assert_eq!(verified.digest(), digest);
    assert_eq!(verified.kernel()[..], *KERNEL);
    assert_eq!(verified.initramfs()[..], *INITRAMFS);
    assert_eq!(verified.signer().to_string().len(), 96);
    assert!(!format!("{verified:?}").contains("kernel bytes fixture"));
}

#[test]
fn refuses_a_revoked_boot_manifest() {
    let (bytes, trust) = bundle_with(|bytes, public| {
        // Magic and length, then the manifest: what the publisher signed.
        let len = u32::from_be_bytes(bytes[8..12].try_into().expect("length")) as usize;
        let statement = [
            b"tinymachines/boot/manifest\0".as_slice(),
            &bytes[..12 + len],
        ]
        .concat();
        evidence_revoking(public, PROVIDER, &PackageDigest::of(&statement).to_string())
    });
    assert_eq!(
        boot::verify(&bytes, &trust, PROVIDER, &boot::dev_guest_target(), NOW, 2)
            .expect_err("refuse a revoked manifest"),
        Error::TrustEvidence
    );
}

#[test]
fn refuses_wrong_scope_target_and_stale_trust() {
    let (bytes, trust) = bundle();
    let (_, unrelated_public) = key();
    let wrong_key = evidence(&unrelated_public, PROVIDER);
    let app_trust = evidence(&unrelated_public, "fixture");
    let mut other_target = boot::dev_guest_target();
    other_target.arch = "x86_64".into();

    for (evidence, target, now, generation, reason) in [
        (
            &wrong_key,
            boot::dev_guest_target(),
            NOW,
            2,
            Error::Publisher,
        ),
        (
            &app_trust,
            boot::dev_guest_target(),
            NOW,
            2,
            Error::Publisher,
        ),
        (&trust, other_target, NOW, 2, Error::Target),
        (
            &trust,
            boot::dev_guest_target(),
            NOW + 1,
            2,
            Error::TrustEvidence,
        ),
        (
            &trust,
            boot::dev_guest_target(),
            NOW,
            3,
            Error::TrustEvidence,
        ),
    ] {
        assert_eq!(
            boot::verify(&bytes, evidence, PROVIDER, &target, now, generation)
                .expect_err("refuse incompatible boot inputs"),
            reason
        );
    }
}

#[test]
fn refuses_modified_signature_payload_or_framing() {
    let (bytes, trust) = bundle();
    let verify =
        |bytes: Vec<u8>| boot::verify(&bytes, &trust, PROVIDER, &boot::dev_guest_target(), NOW, 2);
    let payload_start = bytes.len() - KERNEL.len() - INITRAMFS.len();
    for (offset, expected) in [
        (0, Error::Format),
        (payload_start - 1, Error::Signature),
        (payload_start, Error::Integrity),
        (payload_start + KERNEL.len(), Error::Integrity),
    ] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert_eq!(verify(changed).expect_err("reject changed bytes"), expected);
    }
    for end in [0, 12, payload_start - 1, bytes.len() - 1] {
        assert_eq!(
            verify(bytes[..end].to_vec()).expect_err("reject truncation"),
            Error::Format
        );
    }
    let mut oversized_manifest = bytes.clone();
    oversized_manifest[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        verify(oversized_manifest).expect_err("reject unbounded manifest"),
        Error::Limit
    );
    // A head is read alone: the payload after it is refused, not ignored.
    assert!(matches!(
        boot::verify_head(
            bytes.clone(),
            &trust,
            PROVIDER,
            &boot::dev_guest_target(),
            NOW,
            2
        ),
        Err(Error::Format)
    ));
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        verify(trailing).expect_err("reject trailing byte"),
        Error::Format
    );
}

#[test]
fn sealer_refuses_an_empty_member_and_invalid_key() {
    let (key, _) = key();
    let provenance = PackageDigest::of(b"development build provenance");
    assert_eq!(
        boot::seal_fixture(KERNEL, b"", provenance, key.as_ref())
            .expect_err("reject an empty initramfs"),
        Error::Manifest
    );
    assert_eq!(
        boot::seal_fixture(KERNEL, INITRAMFS, provenance, b"not a key")
            .expect_err("reject a malformed key"),
        Error::Signing
    );
}

#[cfg(target_os = "linux")]
#[test]
fn guest_procfs_is_process_only_and_fails_closed() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-procfs-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create procfs test directory");
    let harness = work.join("procfs.c");
    let binary = work.join("procfs");
    fs::write(
        &harness,
        r#"#define main guest_main
#define mount test_mount
#define ioctl test_ioctl
#include "guest-init.c"
#undef ioctl
#undef mount
#undef main
static int refused;
static int seen;
int test_mount(const char *source, const char *target, const char *type,
               unsigned long flags, const void *data)
{
    seen = strcmp(source, "proc") == 0 && strcmp(target, "/proc") == 0 &&
           strcmp(type, "proc") == 0 &&
           flags == (MS_NOSUID | MS_NODEV | MS_NOEXEC) &&
           strcmp(data, "hidepid=2,subset=pid") == 0;
    return refused;
}
int test_ioctl(int fd, unsigned long request, ...)
{
    (void)fd;
    (void)request;
    return 0;
}
int main(void)
{
    if (mount_processes() != 0 || !seen)
        return 1;
    refused = -1;
    return mount_processes() == -1 ? 0 : 2;
}
"#,
    )
    .expect("write procfs harness");
    let compiled = Command::new("cc")
        .current_dir(root)
        .args([
            "-std=c17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            "tools/boot-bundle",
        ])
        .arg(&harness)
        .args(["-lz", "-o"])
        .arg(&binary)
        .status()
        .expect("compile procfs harness");
    assert!(compiled.success(), "compile the real guest procfs setup");
    let passed = Command::new(&binary).status().expect("run procfs harness");
    fs::remove_dir_all(&work).expect("remove procfs test directory");
    assert!(passed.success(), "process-only procfs and mount refusal");
}

#[cfg(target_os = "linux")]
#[test]
fn guest_runs_a_script_or_a_binary_program() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-script-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create script test directory");
    let harness = work.join("script.c");
    let binary = work.join("script");
    fs::write(
        &harness,
        r##"#define main guest_main
#include "guest-init.c"
#undef main
#include <assert.h>
/* Run `bytes` the way the guest does, and return its exit status. */
static int run(const void *bytes, size_t size)
{
    unlink(SCRIPT_PATH);
    int app = memfd_create("app", MFD_CLOEXEC);
    assert(app >= 0 && write(app, bytes, size) == (ssize_t)size);
    assert(keep_script(app, size) == 0);
    pid_t child = fork();
    if (child == 0) {
        /* As the guest does first; the vsock filter needs it. */
        assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        exec_app(app);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    close(app);
    return WEXITSTATUS(status);
}
/* A `TMFILE1` record of the NULL-ended strings, then `path` and `file`. */
static unsigned char carried[1 << 16];
static size_t carry(unsigned argc, unsigned envc, const char *const *strings,
                    const char *path, const char *file)
{
    memset(carried, 0, 20);
    memcpy(carried, "TMFILE1", 8);
    carried[17] = argc;
    carried[19] = envc;
    memcpy(carried + 20, "/", 2);
    size_t size = 22;
    for (; *strings != NULL; strings++) {
        memcpy(carried + size, *strings, strlen(*strings) + 1);
        size += strlen(*strings) + 1;
    }
    memcpy(carried + size, path, strlen(path) + 1);
    size += strlen(path) + 1;
    memcpy(carried + size, file, strlen(file));
    return size + strlen(file);
}
/* Whether the guest refuses to keep these bytes. */
static int refused(size_t size)
{
    unlink(SCRIPT_PATH);
    int app = memfd_create("app", MFD_CLOEXEC);
    assert(app >= 0 && write(app, carried, size) == (ssize_t)size);
    int result = keep_script(app, size);
    close(app);
    return result != 0;
}
static void records(void)
{
    static const char told[] = "#!/bin/sh\ntest $# = 2 && test \"$1\" = -v && "
                               "test \"$2\" = 'a b' && test \"$K\" = v && exit 7\nexit 1\n";
    const char *const words[] = { "/app", "-v", "a b", "K=v", NULL };
    assert(run(carried, carry(3, 1, words, SCRIPT_PATH, told)) == 7);
    struct stat kept;
    assert(stat(SCRIPT_PATH, &kept) == 0 && (kept.st_mode & 07777) == 0555);
    assert((size_t)kept.st_size == sizeof(told) - 1);

    /* Arguments reach a script started through `env` too. */
    static const char named[] = "#!/usr/bin/env tm-shell\ntest \"$1\" = -v && exit 9\n";
    assert(run(carried, carry(3, 1, words, SCRIPT_PATH, named)) == 9);

    /* A file for a pack's program: written beside it, never executable. */
    unlink(FILE_ROOT "/main.sh");
    const char *const program[] = { SOFTWARE_ROOT "/shells/bin/tm-shell", FILE_ROOT "/main.sh", NULL };
    assert(run(carried, carry(2, 0, program, FILE_ROOT "/main.sh", "exit 5\n")) == 5);
    assert(stat(FILE_ROOT "/main.sh", &kept) == 0 && (kept.st_mode & 07777) == 0444);

    /* Only a pack's own program is started on a file. */
    unlink(FILE_ROOT "/main.sh");
    const char *const outside[] = { "/bin/sh", FILE_ROOT "/main.sh", NULL };
    assert(run(carried, carry(2, 0, outside, FILE_ROOT "/main.sh", "exit 5\n")) == 126);

    static const char *const paths[] = {
        "/etc/passwd", FILE_ROOT, FILE_ROOT "/", FILE_ROOT "/.", FILE_ROOT "/..",
        FILE_ROOT "/a/b", FILE_ROOT "x",
    };
    for (size_t at = 0; at < sizeof(paths) / sizeof(paths[0]); at++)
        assert(refused(carry(2, 0, program, paths[at], "exit 5\n")));
    assert(refused(carry(3, 1, words, SCRIPT_PATH, "")));        /* nothing to run */
    assert(refused(carry(3, 1, words, SCRIPT_PATH, "exit 7\n"))); /* no `#!` */
    assert(refused(carry(3, 1, words, SCRIPT_PATH, told) - sizeof(told))); /* no path's NUL */
}
int main(void)
{
    static const char script[] = "#!/bin/sh\nexit 7\n";
    assert(run(script, sizeof(script) - 1) == 7);
    struct stat kept;
    assert(stat(SCRIPT_PATH, &kept) == 0 && (kept.st_mode & 07777) == 0555);

    static unsigned char elf[1 << 20];
    int fd = open("/bin/true", O_RDONLY);
    ssize_t size = read(fd, elf, sizeof(elf));
    assert(size > 0 && (size_t)size < sizeof(elf));
    assert(run(elf, (size_t)size) == 0 && access(SCRIPT_PATH, F_OK) != 0);
    assert(run("not a program", 13) == 126);

    /* `env` is resolved in pack order; the first pack here lacks the command. */
    static const char named[] = "#!/usr/bin/env tm-shell\nexit 9\n";
    assert(setenv("TM_SOFTWARE", "empty,shells", 1) == 0);
    assert(mkdir(SOFTWARE_ROOT, 0755) == 0);
    assert(mkdir(SOFTWARE_ROOT "/shells", 0755) == 0);
    assert(mkdir(SOFTWARE_ROOT "/shells/bin", 0755) == 0);
    assert(symlink("/bin/sh", SOFTWARE_ROOT "/shells/bin/tm-shell") == 0);
    assert(run(named, sizeof(named) - 1) == 9);
    /* Not found: never run. This host may have its own `env`, so only that. */
    static const char absent[] = "#!/usr/bin/env tm-absent\nexit 9\n";
    assert(run(absent, sizeof(absent) - 1) != 9);
    static const char path[] = "#!/usr/bin/env ../bin/tm-shell\nexit 9\n";
    assert(run(path, sizeof(path) - 1) != 9);
    records();
    return 0;
}
"##,
    )
    .expect("write script harness");
    let compiled = Command::new("cc")
        .current_dir(root)
        .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
        .arg(format!("-DSCRIPT_PATH=\"{}\"", work.join("app").display()))
        .arg(format!("-DFILE_ROOT=\"{}\"", work.display()))
        .arg(format!(
            "-DSOFTWARE_ROOT=\"{}\"",
            work.join("software").display()
        ))
        .args(["-I", "tools/boot-bundle"])
        .arg(&harness)
        .args(["-lz", "-o"])
        .arg(&binary)
        .status()
        .expect("compile script harness");
    assert!(compiled.success(), "compile the real guest program launch");
    let passed = Command::new(&binary).status().expect("run script harness");
    fs::remove_dir_all(&work).expect("remove script test directory");
    assert!(passed.success(), "scripts and binaries both start");
}

#[cfg(target_os = "linux")]
#[test]
fn guest_runs_an_application_record() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-record-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create record test directory");
    let harness = work.join("record.c");
    let binary = work.join("record");
    fs::write(
        &harness,
        r##"#define main guest_main
#include "guest-init.c"
#undef main
#include <assert.h>
#include <sys/resource.h>
#define PROGRAM SOFTWARE_ROOT "/p/sh"
static unsigned char bytes[3 << 20];
static char wide[128 << 10];
static size_t record(unsigned argc, unsigned envc, const char *const *strings)
{
    memset(bytes, 0, 20); /* the IDs stay zero */
    memcpy(bytes, "TMRUN01", 8);
    bytes[16] = argc >> 8;
    bytes[17] = argc;
    bytes[18] = envc >> 8;
    bytes[19] = envc;
    memcpy(bytes + 20, "/", 2);
    size_t size = 22;
    for (; *strings != NULL; strings++) {
        memcpy(bytes + size, *strings, strlen(*strings) + 1);
        size += strlen(*strings) + 1;
    }
    return size;
}
/* Run the bytes the way the guest does, and return the exit status. */
static int run(size_t size)
{
    int app = memfd_create("app", MFD_CLOEXEC);
    assert(app >= 0 && write(app, bytes, size) == (ssize_t)size);
    assert(keep_script(app, size) == 0);
    pid_t child = fork();
    if (child == 0) {
        assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        /* The guest's stack limit, which sets how much Linux passes on. */
        struct rlimit stack;
        assert(getrlimit(RLIMIT_STACK, &stack) == 0);
        stack.rlim_cur = 8 << 20;
        assert(setrlimit(RLIMIT_STACK, &stack) == 0);
        exec_app(app);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    close(app);
    return WEXITSTATUS(status);
}
int main(void)
{
    assert(mkdir(SOFTWARE_ROOT, 0755) == 0);
    assert(mkdir(SOFTWARE_ROOT "/p", 0755) == 0);
    assert(symlink("/bin/sh", PROGRAM) == 0);
    /* Arguments arrive whole, empty ones too. */
    const char *const count[] = { PROGRAM, "-c", "exit $#", "x", "a b", "", NULL };
    assert(run(record(6, 0, count)) == 2);
    /* The environment is exactly what the record holds. */
    const char *const env[] = { PROGRAM, "-c", "test \"$K\" = v && test -z \"$HOME\"", "K=v", NULL };
    assert(run(record(3, 1, env)) == 0);

    const char *const exit7[] = { PROGRAM, "-c", "exit 7", NULL };
    size_t size = record(3, 0, exit7);
    assert(run(size) == 7);
    assert(run(19) == 126);       /* truncated header */
    assert(run(size - 1) == 126); /* no final NUL */
    bytes[size] = 'x';
    assert(run(size + 1) == 126); /* extra bytes */
    bytes[17] = 4;
    assert(run(size) == 126); /* a string short */
    assert(run(record(0, 0, exit7 + 3)) == 126);
    const char *const outside[] = { "/bin/sh", "-c", "exit 7", NULL };
    assert(run(record(3, 0, outside)) == 126);
    const char *const absent[] = { SOFTWARE_ROOT "/p/absent", NULL };
    assert(run(record(1, 0, absent)) == 126);

    /* What sealing allows, Linux starts: every string under 128 KiB, and the
     * strings, their pointers and the program's name within 2 MiB. */
    static const char *big[24] = { PROGRAM, "-c", "exit $#", "x" };
    memset(wide, 'a', sizeof(wide) - 1);
    size_t used = strlen(PROGRAM) + 1;
    unsigned argc = 0;
    for (; argc < 4; argc++)
        used += strlen(big[argc]) + 1 + 8;
    for (; used + sizeof(wide) + 8 <= 2 << 20; argc++) {
        big[argc] = wide;
        used += sizeof(wide) + 8;
    }
    static char last[128 << 10];
    memset(last, 'b', (2 << 20) - used - 1 - 8);
    big[argc++] = last;
    assert(run(record(argc, 0, big)) == (int)argc - 4);
    last[strlen(last)] = 'b'; /* one byte more */
    assert(run(record(argc, 0, big)) == 126);
    return 0;
}
"##,
    )
    .expect("write record harness");
    let compiled = Command::new("cc")
        .current_dir(root)
        .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
        .arg(format!("-DSCRIPT_PATH=\"{}\"", work.join("app").display()))
        .arg(format!(
            "-DSOFTWARE_ROOT=\"{}\"",
            work.join("software").display()
        ))
        .args(["-I", "tools/boot-bundle"])
        .arg(&harness)
        .args(["-lz", "-o"])
        .arg(&binary)
        .status()
        .expect("compile record harness");
    assert!(compiled.success(), "compile the real guest program launch");
    let passed = Command::new(&binary).status().expect("run record harness");
    fs::remove_dir_all(&work).expect("remove record test directory");
    assert!(passed.success(), "records start the program or nothing");
}

/// The unprivileged half of the relay script, which builds the init with
/// AddressSanitizer and UndefinedBehaviorSanitizer. The rest needs root.
#[cfg(target_os = "linux")]
#[test]
fn the_guest_init_shutdown_checks_pass_under_sanitizers() {
    let passed = std::process::Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tools/boot-bundle/test-mailbox-relay.py", "--shutdown-only"])
        .status()
        .expect("run the relay checks");
    assert!(passed.success(), "guest init shutdown checks");
}

/// A base made by `base build-init` must boot wherever a source build's does, so
/// both compile the one init. The builder image fixes which file that is.
#[test]
fn both_build_paths_compile_the_one_init() {
    let managed = include_str!("../crates/tm-build/builders/toolchains/nix/init.nix.in");
    let script = include_str!("../tools/boot-bundle/build-initramfs.sh");
    let init = include_str!("../tools/boot-bundle/guest-init.c");
    assert!(managed.contains("\"$src/guest-init.c\""));
    assert!(script.contains("\"$inputs/guest-init.c\" \"${zlib_flags[@]}\" -o init"));
    assert!(init.contains("getenv(\"TM_HOST_CONNECTS\")"));
}

/// The app gets no new vsock. This runs the real `exec_app` on the host kernel;
/// the probe is this same harness, run as the app.
#[cfg(target_os = "linux")]
#[test]
fn the_app_is_refused_new_vsock_sockets() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-vsock-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create vsock test directory");
    let harness = work.join("vsock.c");
    fs::write(
        &harness,
        r#"#define _GNU_SOURCE
#define main guest_main
#define prctl test_prctl
#include "guest-init.c"
#undef prctl
#undef main
#include <stdarg.h>
static int refuse_filter;
int test_prctl(int option, ...)
{
    va_list list;
    va_start(list, option);
    unsigned long a = va_arg(list, unsigned long), b = va_arg(list, unsigned long);
    unsigned long c = va_arg(list, unsigned long), d = va_arg(list, unsigned long);
    va_end(list);
    if (refuse_filter && option == PR_SET_SECCOMP)
        return -1;
    return (int)syscall(SYS_prctl, option, a, b, c, d);
}
static int probe(void)
{
    int pair[2];
    if (syscall(SYS_prctl, PR_GET_SECCOMP, 0, 0, 0, 0) != 2)
        return 1;
    if (socket(AF_VSOCK, SOCK_STREAM, 0) >= 0 || errno != EAFNOSUPPORT)
        return 2;
    if (socketpair(AF_VSOCK, SOCK_STREAM, 0, pair) == 0 || errno != EAFNOSUPPORT)
        return 3;
    /* Without the filter a kernel that has io_uring answers EFAULT. */
    if (syscall(SYS_io_uring_setup, 1, NULL) >= 0 || errno != ENOSYS)
        return 4;
    if (socket(AF_UNIX, SOCK_STREAM, 0) < 0 || socket(AF_INET, SOCK_STREAM, 0) < 0)
        return 5;
    return 0;
}
static int run_app(void)
{
    int self = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    pid_t child = fork();
    if (child == 0) {
        if (self < 0 || syscall(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(100);
        exec_app(self);
    }
    int status = -1;
    if (child < 0 || waitpid(child, &status, 0) != child)
        return -1;
    close(self);
    return status;
}
int main(int argc, char **argv)
{
    if (argc == 1 && strcmp(argv[0], "app") == 0)
        return probe();
    int status = run_app();
#ifdef WRONG_ARCH
    /* Built for an architecture this machine is not: the app is killed. */
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS ? 0 : 1;
#else
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "app status %d\n", status);
        return 1;
    }
    refuse_filter = 1;
    status = run_app();
    return WIFEXITED(status) && WEXITSTATUS(status) == 126 ? 0 : 2;
#endif
}
"#,
    )
    .expect("write vsock harness");
    for arch in [&[][..], &["-DGUEST_AUDIT_ARCH=0", "-DWRONG_ARCH"]] {
        let binary = work.join("vsock");
        let compiled = Command::new("cc")
            .current_dir(root)
            .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
            .args(arch)
            .args(["-I", "tools/boot-bundle"])
            .arg(&harness)
            .args(["-lz", "-o"])
            .arg(&binary)
            .status()
            .expect("compile vsock harness");
        assert!(compiled.success(), "compile the real app launch");
        let passed = Command::new(&binary).status().expect("run vsock harness");
        assert!(passed.success(), "app launch filter {arch:?}");
    }
    fs::remove_dir_all(&work).expect("remove vsock test directory");
}

/// The launch record comes from outside the guest. Each case is parsed from an
/// allocation of exactly its size, so AddressSanitizer catches any over-read.
#[cfg(target_os = "linux")]
#[test]
fn guest_parses_an_image_launch_record() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-image-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create image record test directory");
    let harness = work.join("image.c");
    let binary = work.join("image");
    fs::write(
        &harness,
        r##"#define main guest_main
#include "guest-init.c"
#undef main
#include <assert.h>
static unsigned char record[max_app_bytes + 1];
static size_t length;
static struct image_launch parsed;
static void put(const char *string)
{
    size_t size = strlen(string) + 1;
    assert(length + size <= sizeof(record));
    memcpy(record + length, string, size);
    length += size;
}
/* "TMIMAGE1", uid, gid, argc, envc and cwd; the strings follow. */
static void head(unsigned int argc, unsigned int envc, const char *cwd)
{
    memset(record, 0, sizeof(record));
    memcpy(record, "TMIMAGE1", 8);
    record[16] = (unsigned char)(argc >> 8);
    record[17] = (unsigned char)argc;
    record[18] = (unsigned char)(envc >> 8);
    record[19] = (unsigned char)envc;
    length = 20;
    put(cwd);
}
static void fill(unsigned int argc, unsigned int envc)
{
    head(argc, envc, "/");
    for (unsigned int i = 0; i < argc + envc; i++)
        put("x");
}
static void sample(const char *cwd)
{
    head(3, 1, cwd);
    put("sh");
    put("-c");
    put("true");
    put("PATH=/bin");
}
static int parse(size_t size)
{
    static unsigned char *exact;
    static char **list;
    free(exact); /* the last result pointed into it until now */
    free(list);
    list = NULL;
    exact = malloc(size ? size : 1);
    assert(exact != NULL);
    memcpy(exact, record, size);
    int result = parse_launch("TMIMAGE1", exact, size, &parsed);
    if (result == 0)
        list = parsed.argv; /* the environment is in the same list */
    return result;
}
int main(void)
{
    sample("/");
    memset(&parsed, 0xff, sizeof(parsed));
    assert(parse(length) == 0);
    assert(parsed.uid == 0 && parsed.gid == 0 && strcmp(parsed.cwd, "/") == 0);
    assert(strcmp(parsed.argv[0], "sh") == 0 && strcmp(parsed.argv[1], "-c") == 0);
    assert(strcmp(parsed.argv[2], "true") == 0 && parsed.argv[3] == NULL);
    assert(strcmp(parsed.envp[0], "PATH=/bin") == 0 && parsed.envp[1] == NULL);

    memcpy(record + 8, "\x01\x02\x03\x04\xf5\xf6\xf7\xf8", 8);
    assert(parse(length) == 0);
    assert(parsed.uid == 0x01020304u && parsed.gid == 0xf5f6f7f8u);
    /* setresuid and setresgid read -1 as "leave unchanged", so it is no id. */
    memcpy(record + 8, "\xff\xff\xff\xff\0\0\0\1", 8);
    assert(parse(length) == -1);
    memcpy(record + 8, "\0\0\0\1\xff\xff\xff\xff", 8);
    assert(parse(length) == -1);
    memcpy(record + 8, "\xff\xff\xff\xfe\xff\xff\xff\xfe", 8);
    assert(parse(length) == 0);

    for (size_t size = 0; size < length; size++)
        assert(parse(size) == -1);
    assert(parse(length + 1) == -1); /* one trailing byte */
    record[7] = '2';
    assert(parse(length) == -1);
    sample("tmp");
    assert(parse(length) == -1);
    sample("");
    assert(parse(length) == -1);

    /* As many strings as the record holds. */
    fill(1000, 1000);
    assert(parse(length) == 0);
    assert(strcmp(parsed.argv[999], "x") == 0 && parsed.argv[1000] == NULL);
    assert(strcmp(parsed.envp[999], "x") == 0 && parsed.envp[1000] == NULL);
    fill(0, 0);
    assert(parse(length) == -1);
    head(65535, 65535, "/"); /* counts with no strings behind them */
    assert(parse(length) == -1);

    /* One argument long enough to make the record exactly `total` bytes. */
    for (size_t total = max_app_bytes; total <= max_app_bytes + 1; total++) {
        head(1, 0, "/");
        memset(record + length, 'a', total - length - 1);
        assert(parse(total) == (total == max_app_bytes ? 0 : -1));
    }
    return 0;
}
"##,
    )
    .expect("write image record harness");
    // A 39-bit kernel (Raspberry Pi 4) has no room for AddressSanitizer's heap.
    let probe = work.join("probe.c");
    fs::write(&probe, "int main(void){return 0;}").expect("write sanitizer probe");
    let probed = Command::new("cc")
        .arg("-fsanitize=address")
        .arg(&probe)
        .arg("-o")
        .arg(&binary)
        .status()
        .expect("compile sanitizer probe");
    assert!(probed.success(), "compile with AddressSanitizer");
    let started = Command::new(&binary).output().expect("run sanitizer probe");
    let sanitizers = if String::from_utf8_lossy(&started.stderr).contains("sanitizer_allocator") {
        eprintln!(
            "AddressSanitizer cannot start on this kernel; checking undefined behaviour only"
        );
        "-fsanitize=undefined"
    } else {
        "-fsanitize=address,undefined"
    };
    let compiled = Command::new("cc")
        .current_dir(root)
        .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
        .args([sanitizers, "-fno-sanitize-recover=all"])
        .args(["-I", "tools/boot-bundle"])
        .arg(&harness)
        .args(["-lz", "-o"])
        .arg(&binary)
        .status()
        .expect("compile image record harness");
    assert!(compiled.success(), "compile the real guest record parser");
    let passed = Command::new(&binary)
        .status()
        .expect("run image record harness");
    fs::remove_dir_all(&work).expect("remove image record test directory");
    assert!(passed.success(), "launch record parsing and refusals");
}

/// The sandbox around a program that may be root. Every refusal here was seen to
/// be allowed when the protection it names was taken out.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs Linux root"]
fn guest_runs_a_program_inside_an_image_root() {
    use std::{fs, os::unix::fs::symlink, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-root-test-{}", std::process::id()));
    let bin = work.join("image/bin");
    fs::create_dir_all(&bin).expect("create image directory");
    fs::copy("/bin/busybox", bin.join("busybox")).expect("copy the static BusyBox");
    for applet in ["sh", "true"] {
        symlink("busybox", bin.join(applet)).expect("link applet");
    }
    let compile = |name: &str, source: &str, output: &Path, flags: &[String]| {
        let path = work.join(name);
        fs::write(&path, source).expect("write C source");
        let compiled = Command::new("cc")
            .current_dir(root)
            .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
            .args(["-I", "tools/boot-bundle"])
            .args(flags)
            .arg(&path)
            .args(["-lz", "-o"])
            .arg(output)
            .status()
            .expect("compile C source");
        assert!(compiled.success(), "compile {name}");
    };
    compile(
        "probe.c",
        r#"#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <sys/ptrace.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    /* The path given is on a read-only mount, or this kernel does not have it. */
    if (argc == 2)
        return access(argv[1], W_OK) != 0 && (errno == EROFS || errno == ENOENT) ? 0 : 1;
    /* Shared memory that outlives this process, unless its namespace goes too. */
    if (argc == 3)
        return shmget(0x746d, 4096, IPC_CREAT | IPC_EXCL | 0600) >= 0 ? 0 : 1;
    for (int fd = 3; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) >= 0)
            return 1;
    if (socket(AF_VSOCK, SOCK_STREAM, 0) >= 0 || errno != EAFNOSUPPORT)
        return 2;
    if (ptrace(PTRACE_ATTACH, 1, 0, 0) == 0) {
        /* Let it go again, or this failure would only show as a hang. */
        waitpid(1, NULL, __WALL);
        ptrace(PTRACE_DETACH, 1, 0, 0);
        return 3;
    }
    return errno == EPERM ? 0 : 4;
}
"#,
        &bin.join("probe"),
        &["-static".into()],
    );
    let binary = work.join("harness");
    compile(
        "harness.c",
        r##"#define main guest_main
#include "guest-init.c"
#undef main
#include <assert.h>
static char out[4096];
static size_t put(unsigned char *record, size_t at, const char *string)
{
    memcpy(record + at, string, strlen(string) + 1);
    return at + strlen(string) + 1;
}
/* Run a launch record the way the guest does; its wait status, and stdout in `out`. */
static int run(uint32_t id, const char *cwd, const char *const argv[])
{
    static unsigned char record[4096];
    uint16_t argc = 0;
    while (argv[argc] != NULL)
        argc++;
    memcpy(record, "TMIMAGE1", 8);
    store_be32(record + 8, id);
    store_be32(record + 12, id);
    store_be32(record + 16, (uint32_t)argc << 16 | 2);
    size_t size = put(record, 20, cwd);
    for (int i = 0; i < argc; i++)
        size = put(record, size, argv[i]);
    size = put(record, size, "GREETING=hi");
    size = put(record, size, "PATH=/bin");
    int app = memfd_create("app", MFD_CLOEXEC), ends[2], errors[2];
    assert(app >= 0 && write(app, record, size) == (ssize_t)size && pipe(ends) == 0 &&
           pipe(errors) == 0);
    pid_t child = fork();
    if (child == 0) {
        /* Also leaves the pipe's own descriptors open, as the relay's are. */
        dup2(ends[1], 1);
        dup2(errors[1], 2);
        exec_app(app);
    }
    close(ends[1]);
    close(errors[1]);
    close(app);
    size_t got = 0;
    ssize_t n;
    while ((n = read(ends[0], out + got, sizeof(out) - 1 - got)) > 0)
        got += (size_t)n;
    out[got] = '\0';
    close(ends[0]);
    /* Shown with this test's own messages. */
    char error[512];
    while ((n = read(errors[0], error, sizeof(error))) > 0)
        assert(write(2, error, (size_t)n) == n);
    close(errors[0]);
    int status;
    assert(waitpid(child, &status, 0) == child);
    return status;
}
static int failed;
static void expect(int status, int code, const char *stdout_, const char *what)
{
    int got = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    if (got == code && strcmp(out, stdout_) == 0)
        return;
    fprintf(stderr, "%s: status %d, wanted %d; stdout '%s', wanted '%s'\n",
            what, got, code, out, stdout_);
    failed = 1;
}
static void shell(uint32_t id, const char *script, int code, const char *stdout_)
{
    expect(run(id, "/", (const char *const[]){ "sh", "-c", script, NULL }), code, stdout_, script);
}
static void refused(const char *command)
{
    char script[512];
    snprintf(script, sizeof(script), "if %s; then echo allowed; else echo refused; fi", command);
    shell(0, script, 0, "refused\n");
}
int main(void)
{
    alarm(60);
    shell(0, "echo $GREETING; pwd", 0, "hi\n/\n");
    shell(0, "echo x >/marker && cat /marker", 0, "x\n");
    assert(access(IMAGE_ROOT "/marker", F_OK) != 0 && errno == ENOENT);
    shell(0, "test ! -e /marker", 0, "");
    shell(0, "exit 3", 3, "");
    shell(0, "kill -TERM $$", -SIGTERM, "");
    /* Its process group must not hold the relay. */
    shell(0, "kill -TERM 0; sleep 1", -SIGTERM, "");
    time_t start = time(NULL);
    shell(0, "sleep 30 & echo done", 0, "done\n");
    assert(time(NULL) - start < 5);
    expect(run(0, "/", (const char *const[]){ "nope", NULL }), 127, "", "missing program");
    expect(run(0, "/missing", (const char *const[]){ "sh", "-c", "true", NULL }), 126, "",
           "missing directory");
    expect(run(UINT32_MAX, "/", (const char *const[]){ "true", NULL }), 126, "", "invalid record");
    shell(1000, "id -u; id -g; id -G", 0, "1000\n1000\n1000\n");
    shell(1000, "echo x >/marker", 1, "");
    shell(1000, "echo t >/tmp/f && echo s >/dev/shm/f && cat /tmp/f /dev/shm/f", 0, "t\ns\n");
    shell(0, "echo lost >/dev/null; echo kept >/dev/stdout; head -c 5 /dev/zero | wc -c; "
             "head -c 5 /dev/urandom | wc -c; echo x | cat /dev/fd/0", 0, "kept\n5\n5\nx\n");
    /* Only the namespace's own init, a copy of this process, and the shell. */
    shell(0, "echo $$; cat /proc/1/comm; set -- /proc/[0-9]*; echo $#", 0, "2\nharness\n2\n");
    /* CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE */
    static const char state[] = "grep -E '^(Cap|NoNewPrivs)' /proc/self/status";
#define ZERO "0000000000000000\n"
#define KEPT "00000000000005fb\n"
    shell(0, state, 0, "CapInh:\t" ZERO "CapPrm:\t" KEPT "CapEff:\t" KEPT "CapBnd:\t" KEPT
                       "CapAmb:\t" ZERO "NoNewPrivs:\t1\n");
    shell(1000, state, 0, "CapInh:\t" ZERO "CapPrm:\t" ZERO "CapEff:\t" ZERO "CapBnd:\t" KEPT
                          "CapAmb:\t" ZERO "NoNewPrivs:\t1\n");
    /* A program that is not root opens these by path; the relay made the pipes. */
    shell(1000, "echo kept >/dev/stdout", 0, "kept\n");
    shell(1000, "echo kept >/dev/stderr", 0, "");
    for (int i = 0; i < 2; i++)
        expect(run(0, "/", (const char *const[]){ "probe", "shared", "memory", NULL }), 0, "",
               i == 0 ? "shared memory, first run" : "shared memory left by the last run");
    refused("mount -o remount,rw /");
    refused("mknod /tmp/d b 254 0");
    refused("chroot / true");
    /* The same value back, and only a help request: neither changes the test host. */
    refused("v=$(cat /proc/sys/kernel/core_pattern) && echo \"$v\" >/proc/sys/kernel/core_pattern");
    if (access("/proc/sysrq-trigger", F_OK) == 0)
        refused("echo h >/proc/sysrq-trigger");
    refused("f=/proc/irq/default_smp_affinity; v=$(cat $f) && echo \"$v\" >$f");
    static const char *const fixed[] = { "/proc/bus", "/proc/fs", "/proc/irq" };
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++)
        expect(run(0, "/", (const char *const[]){ "probe", fixed[i], NULL }), 0, "", fixed[i]);
    expect(run(0, "/", (const char *const[]){ "probe", NULL }), 0, "", "vsock, ptrace, descriptors");
    /* An image cannot aim the sandbox's own mounts elsewhere. */
    assert(symlink("/tmp", IMAGE_ROOT "/proc") == 0);
    shell(0, "echo ran", 126, "");
    return failed;
}
"##,
        &binary,
        &[
            format!("-DIMAGE_ROOT=\"{}\"", work.join("image").display()),
            format!("-DIMAGE_WORK=\"{}\"", work.join("work").display()),
        ],
    );
    let passed = Command::new(&binary).status().expect("run image harness");
    fs::remove_dir_all(&work).expect("remove image root test directory");
    assert!(passed.success(), "a program inside an image's root");
}

/// A volume is formatted only when the host says so, keeps its files across
/// machines, and shows its disk only ciphertext. This runs the real volume code
/// on the host kernel, over loop devices.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs Linux root, dm-crypt and loop devices"]
fn guest_mounts_an_encrypted_volume() {
    use std::{fs, path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = std::env::temp_dir().join(format!("tm-volume-test-{}", std::process::id()));
    fs::create_dir(&work).expect("create volume test directory");
    let harness = work.join("volume.c");
    fs::write(
        &harness,
        r##"#define _GNU_SOURCE
#include <sys/types.h>
static const char *disk_path;
static dev_t disk_device;
#define VOLUME_DISK "%s"
#define VOLUME_DISK_NAME(index) disk_path
#define VOLUME_FORMATTER "/usr/sbin/mke2fs"
#define main guest_main
#include "guest-init.c"
#undef main
#include <assert.h>

/* As the host does, over a socket: 0 if the guest says it mounted. */
static int attach(int format, unsigned char fill)
{
    int ends[2];
    assert(mknod(disk_path, S_IFBLK | 0600, disk_device) == 0 || errno == EEXIST);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    const char *path = VOLUME_ROOT "/notes";
    unsigned char message[4 + 255 + volume_key_bytes] = { 1, 0, (unsigned char)format,
                                                          (unsigned char)strlen(path) };
    memcpy(message + 4, path, strlen(path));
    memset(message + 4 + strlen(path), fill, volume_key_bytes);
    size_t size = 4 + strlen(path) + volume_key_bytes;
    assert(write_exact(ends[0], message, size) == 0);
    int result = mount_volumes(ends[1]);
    if (result == 0) {
        unsigned char said[sizeof(volumes_mounted) - 1];
        assert(read_exact(ends[0], said, sizeof(said)) == 0);
        assert(memcmp(said, volumes_mounted, sizeof(said)) == 0);
    }
    close(ends[0]);
    close(ends[1]);
    return result;
}

static void detach(void)
{
    assert(release_volumes() == 0);
    int control = open("/dev/mapper/control", O_RDWR);
    union dm_request request;
    dm_prepare(&request, "tm-volume-0");
    /* The host's udev may still be looking at the device it just saw change. */
    int removed;
    for (int tries = 0; (removed = ioctl(control, DM_DEV_REMOVE, &request)) != 0 &&
                        errno == EBUSY && tries < 100; tries++) {
        usleep(20000);
        dm_prepare(&request, "tm-volume-0");
    }
    if (removed != 0)
        perror("DM_DEV_REMOVE");
    assert(removed == 0);
    close(control);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    /* The guest removes the nodes it mounted from, so give it one of its own. */
    struct stat loop;
    assert(stat(argv[1], &loop) == 0);
    disk_path = VOLUME_ROOT ".disk";
    disk_device = loop.st_rdev;
    assert(volume_path(VOLUME_ROOT "/a") && volume_path(VOLUME_ROOT "/a/b.c"));
    const char *const refused[] = {
        VOLUME_ROOT, VOLUME_ROOT "/", VOLUME_ROOT "x/a", "/etc", VOLUME_ROOT "/..",
        VOLUME_ROOT "/a/../b", VOLUME_ROOT "/./a", VOLUME_ROOT "//a", VOLUME_ROOT "/a/",
        VOLUME_ROOT "/a b",
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
        assert(!volume_path(refused[i]));
    assert(overlap("/data/a", "/data/a") && overlap("/data/a", "/data/a/b") &&
           overlap("/data/a/b", "/data/a"));
    assert(!overlap("/data/a", "/data/ab") && !overlap("/data/a", "/data/b"));

    assert(unshare(CLONE_NEWNS) == 0 && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0);
    assert(attach(1, 7) == 0);
    int file = open(VOLUME_ROOT "/notes/kept", O_WRONLY | O_CREAT, 0600);
    assert(file >= 0 && write(file, "tinymachines-plaintext", 22) == 22 && close(file) == 0);
    detach();

    assert(attach(0, 7) == 0);
    char got[22];
    file = open(VOLUME_ROOT "/notes/kept", O_RDONLY);
    assert(file >= 0 && read(file, got, sizeof(got)) == 22 && close(file) == 0);
    assert(memcmp(got, "tinymachines-plaintext", 22) == 0);
    detach();

    /* A wrong key is refused and nothing is formatted over. */
    assert(attach(0, 8) != 0);
    detach();
    assert(attach(0, 7) == 0);
    assert(access(VOLUME_ROOT "/notes/kept", F_OK) == 0);
    detach();
    return 0;
}
"##,
    )
    .expect("write volume harness");
    let binary = work.join("volume");
    let data = work.join("data");
    let compiled = Command::new("cc")
        .current_dir(root)
        .args(["-std=c17", "-Wall", "-Wextra", "-Werror"])
        .args(["-I", "tools/boot-bundle"])
        .arg(format!("-DVOLUME_ROOT=\"{}\"", data.display()))
        .arg(&harness)
        .args(["-lz", "-o"])
        .arg(&binary)
        .status()
        .expect("compile C source");
    assert!(compiled.success(), "compile the volume harness");

    let disk = work.join("disk");
    fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 20))
        .expect("create the disk");
    let found = Command::new("losetup")
        .args(["--find", "--show"])
        .arg(&disk)
        .output()
        .expect("attach a loop device");
    let device = String::from_utf8_lossy(&found.stdout).trim().to_owned();
    assert!(found.status.success(), "attach a loop device");
    let passed = Command::new(&binary).arg(&device).status();
    let _ = Command::new("losetup").args(["--detach", &device]).status();
    let raw = fs::read(&disk).expect("read the disk");
    fs::remove_dir_all(&work).expect("remove volume test directory");
    assert!(passed.expect("run volume harness").success(), "volumes");
    assert!(
        !raw.windows(22)
            .any(|window| window == b"tinymachines-plaintext"),
        "the disk holds only ciphertext"
    );
}
