/* Bootstrap seed init: load the distro kernel's modules, then prove the devices
 * this VMM gives a builder work. It exists only to run Nix once so that our own
 * minimal kernel can be built; it is never shipped or trusted. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int load(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    long result = syscall(SYS_finit_module, fd, "", 0);
    close(fd);
    return (int)result;
}

int main(void)
{
    char path[160];
    FILE *list = fopen("/modules", "r");
    while (list && fgets(path, sizeof(path), list)) {
        path[strcspn(path, "\n")] = 0;
        if (load(path) != 0)
            printf("seed: module %s failed\n", path);
    }
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) != 0)
        puts("seed: devtmpfs failed");
    struct stat block;
    for (int attempt = 0; attempt < 100 && stat("/dev/vda", &block) != 0; ++attempt)
        usleep(20000);
    mkdir("/base", 0755);
    int mounted = mount("/dev/vda", "/base", "ext4", MS_RDONLY, "noload") == 0;
    puts(mounted ? "seed: ext4 disk mounted" : "seed: ext4 disk failed");
    int vsock = socket(40 /* AF_VSOCK */, SOCK_STREAM, 0);
    puts(vsock >= 0 ? "seed: vsock socket ok" : "seed: vsock failed");
    /* The disk is the root of the one job: run its /seed-run inside it. */
    if (mounted && access("/base/seed-run", R_OK) == 0) {
        mount("proc", "/base/proc", "proc", 0, NULL);
        mount("sysfs", "/base/sys", "sysfs", 0, NULL);
        mount("/dev", "/base/dev", NULL, MS_BIND, NULL);
        fflush(stdout);
        pid_t job = fork();
        if (job == 0) {
            if (chroot("/base") == 0 && chdir("/") == 0)
                execl("/bin/sh", "sh", "/seed-run", (char *)NULL);
            _exit(127);
        }
        int status = 0;
        waitpid(job, &status, 0);
        printf("seed: job exited %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return 1;
}
