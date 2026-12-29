/* First offline managed Nix job: compile one pinned C source into a static ELF.
 * Included only by the job payload, not the version probe. */
static int read_build_input(void)
{
    return open("/base/etc/tinymachines/nix-registration", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
}

static bool run_nix(int output, bool register_inputs, const char *recipe)
{
    int input = register_inputs ? read_build_input() : -1;
    if (register_inputs && input < 0)
        return false;
    pid_t child = fork();
    if (child == 0) {
        if ((input >= 0 && dup2(input, STDIN_FILENO) < 0) ||
            (output >= 0 && dup2(output, STDOUT_FILENO) < 0) ||
            chroot("/base") != 0 || chdir("/tmp") != 0 || setgroups(0, NULL) != 0 ||
            setgid(65534) != 0 || setuid(65534) != 0 ||
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(125);
        char *const env[] = {"HOME=/tmp", "PATH=/bin", "LC_ALL=C", "NO_COLOR=1",
                             "NIX_CONFIG=experimental-features = nix-command\nsandbox = false\nsubstituters =\nbuilders =\n", NULL};
        if (register_inputs) {
            char *const argv[] = {"nix-store", "--load-db", NULL};
            execve("/bin/nix-store", argv, env);
        } else {
            char *const argv[] = {"nix", "build", "--offline", "--impure", "--no-link",
                                 "--print-out-paths", "--file", (char *)recipe, NULL};
            execve("/bin/nix", argv, env);
        }
        _exit(126);
    }
    if (input >= 0)
        close(input);
    if (child < 0)
        return false;
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool mount_job_state(void)
{
    /* One disposable builder VM per job. The verified disk stays read-only;
       only this guest's private overlay, state DB and scratch are writable. */
    return (mkdir("/dev/pts", 0755) == 0 || errno == EEXIST) &&
        mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
              "newinstance,ptmxmode=0666,mode=0620") == 0 &&
        (unlink("/dev/ptmx") == 0 || errno == ENOENT) &&
        symlink("pts/ptmx", "/dev/ptmx") == 0 &&
        mount("/dev", "/base/dev", NULL, MS_BIND | MS_REC, NULL) == 0 &&
        mkdir("/scratch", 0700) == 0 &&
        mount("tmpfs", "/scratch", "tmpfs", MS_NOSUID | MS_NODEV, "size=192M,mode=0700") == 0 &&
        mkdir("/scratch/upper", 0700) == 0 && mkdir("/scratch/work", 0700) == 0 &&
        chown("/scratch/upper", 65534, 65534) == 0 && chmod("/scratch/upper", 0755) == 0 &&
        mount("overlay", "/base/nix/store", "overlay", MS_NOSUID | MS_NODEV,
              "lowerdir=/base/nix/store,upperdir=/scratch/upper,workdir=/scratch/work") == 0 &&
        chown("/base/nix/store", 65534, 65534) == 0 &&
        mount("tmpfs", "/base/nix/var", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
              "size=24M,mode=0700,uid=65534,gid=65534") == 0 &&
        mkdir("/base/nix/var/nix", 0700) == 0 &&
        chown("/base/nix/var/nix", 65534, 65534) == 0;
}

static bool return_artifact(int channel, int output, const unsigned char *job)
{
    char path[128];
    ssize_t len = pread(output, path, sizeof(path) - 1, 0);
    if (len <= 11 || (size_t)len >= sizeof(path) - 1 || path[len - 1] != '\n' ||
        memcmp(path, "/nix/store/", 11) != 0)
        return false;
    path[len - 1] = '\0';
    for (ssize_t i = 11; i < len - 1; ++i)
        if (!((path[i] >= 'a' && path[i] <= 'z') || (path[i] >= '0' && path[i] <= '9') || path[i] == '-'))
            return false;
    char artifact[sizeof(path) + 5];
    if (snprintf(artifact, sizeof(artifact), "/base%s", path) >= (int)sizeof(artifact))
        return false;
    return return_artifact_bytes(channel, artifact, job);
}

/* The host stages bounded literal data, not a guest shell command or Nix
 * expression. The selected builder image supplies the pinned image recipe. */
static bool stage_template(const unsigned char *source, size_t bytes)
{
    if (mkdir("/base/tmp/template", 0755) != 0)
        return false;
    for (unsigned files = 0; bytes != 0; ++files) {
        if (files == 64 || bytes < 5)
            return false;
        size_t name = source[0];
        uint32_t data = load_be32(source + 1);
        source += 5;
        bytes -= 5;
        if (name == 0 || name > 64 || name > bytes || data > bytes - name || source[0] == '.')
            return false;
        for (size_t i = 0; i < name; ++i) {
            unsigned char c = source[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
                return false;
        }
        char path[84];
        if (snprintf(path, sizeof(path), "/base/tmp/template/%.*s", (int)name, source) >= (int)sizeof(path) ||
            !copy_source(path, source + name, data))
            return false;
        source += name + data;
        bytes -= name + data;
    }
    return true;
}

static bool run_build_job(int channel)
{
    unsigned char job[JOB_SIZE];
    size_t bytes;
    unsigned char *source = accept_job(channel, job, 1, 0xc0, "/base/etc/tinymachines/nix-registration", &bytes);
    /* 0x81 is a filesystem template, 0x41 the sources of a boot init; both
       arrive as the same flat files and differ only in the pinned recipe. */
    const char *recipe = source == NULL || job[8] == 1 ? "/etc/tinymachines/compile.nix"
        : job[8] == 0x81 ? "/etc/tinymachines/rootfs.nix" : "/etc/tinymachines/init.nix";
    bool staged = source != NULL &&
        (job[8] == 1 ? copy_source("/base/tmp/input.c", source, bytes) : stage_template(source, bytes)) &&
        mount_job_state();
    free(source);
    if (!staged) {
        fputs("builder job pins or staging refused\n", stderr);
        return false;
    }
    int output = open("/base/tmp/nix-result", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (output < 0)
        return false;
    bool ok = run_nix(-1, true, recipe) && run_nix(output, false, recipe) && return_artifact(channel, output, job);
    close(output);
    return ok;
}
