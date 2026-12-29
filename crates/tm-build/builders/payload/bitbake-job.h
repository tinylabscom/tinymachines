/* Pinned offline BitBake C fixture. Full Yocto image jobs need a separate template contract. */
static bool invoke_bitbake_step(bool format_scratch)
{
    pid_t child = fork();
    if (child == 0) {
        if (chroot("/base") != 0 || chdir(format_scratch ? "/" : "/work") != 0)
            _exit(125);
        char *const env[] = {"HOME=/work", "PATH=/bin", "LC_ALL=en_US.UTF-8",
            "LOCALE_ARCHIVE=/usr/lib/locale/locale-archive", "PYTHONDONTWRITEBYTECODE=1",
            "BBPATH=/work:/opt/tm-bitbake-fixture", NULL};
        if (format_scratch) {
            char *const args[] = {"mke2fs", "-q", "-F", "-t", "ext4", "-m", "0", "/dev/vdb", NULL};
            execve("/bin/mke2fs", args, env);
        } else {
            if (setgroups(0, NULL) != 0 || setgid(65534) != 0 || setuid(65534) != 0 ||
                prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
                _exit(125);
            char *const args[] = {"python3", "/opt/poky/bitbake/bin/bitbake", "-c", "compile", "tm-entrypoint", NULL};
            execve("/bin/python3", args, env);
        }
        _exit(126);
    }
    if (child < 0)
        return false;
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool prepare_bitbake_workspace(void)
{
    struct stat disk;
    if (lstat("/dev/vdb", &disk) != 0 || !S_ISBLK(disk.st_mode) ||
        (mkdir("/dev/shm", 0755) != 0 && errno != EEXIST) ||
        mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
              "size=32M,mode=1777") != 0 ||
        mount("/dev", "/base/dev", NULL, MS_BIND | MS_REC, NULL) != 0 ||
        !invoke_bitbake_step(true) ||
        mount("/dev/vdb", "/base/work", "ext4", MS_NOSUID | MS_NODEV, NULL) != 0 ||
        chown("/base/work", 65534, 65534) != 0 || mkdir("/base/work/conf", 0755) != 0)
        return false;
    size_t size;
    unsigned char *bytes = read_bounded_file("/base/opt/tm-bitbake-fixture/conf/bblayers.conf", 65536, &size);
    bool ok = bytes != NULL && copy_source("/base/work/conf/bblayers.conf", bytes, size);
    free(bytes);
    return ok;
}

static bool run_build_job(int channel)
{
    unsigned char job[JOB_SIZE];
    size_t size;
    unsigned char *source = accept_job(channel, job, 2, 0, "/base/etc/tinymachines/bitbake-inputs.lock", &size);
    bool staged = source != NULL && prepare_bitbake_workspace() && copy_source("/base/work/input.c", source, size);
    free(source);
    if (!staged) {
        fputs("BitBake job pins or scratch refused\n", stderr);
        return false;
    }
    return invoke_bitbake_step(false) && return_artifact_bytes(channel, "/base/work/fixture-app", job);
}
