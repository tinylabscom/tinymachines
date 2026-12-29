/* ABI 2 builder boot probe. The runtime job protocol is deliberately separate. */
#define _GNU_SOURCE
// Bytes in the SHA-384 digests that bind each job to the host.
#define DIGEST_SIZE 48

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <linux/vm_sockets.h>
#include <sys/wait.h>
#include <unistd.h>

static bool matches_file(const char *path, const char *expected)
{
    char bytes[16];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    ssize_t size = read(fd, bytes, sizeof(bytes));
    close(fd);
    size_t expected_size = strlen(expected);
    return size >= 0 && (size_t)size == expected_size &&
           memcmp(bytes, expected, expected_size) == 0;
}

static bool mount_verified_base(void)
{
    struct stat block;
    /* Linux's built-in initramfs already supplies /dev and a console node. */
    if (mkdir("/base", 0755) != 0 ||
        (mkdir("/dev", 0755) != 0 && errno != EEXIST) ||
        mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) != 0)
        return false;
    /* Driver discovery is asynchronous. Never accept another device. */
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        if (lstat("/dev/vda", &block) == 0) {
            return S_ISBLK(block.st_mode) &&
                   mount("/dev/vda", "/base", "ext4",
                         MS_RDONLY | MS_NOSUID | MS_NODEV, "noload") == 0;
        }
        if (errno != ENOENT)
            return false;
        usleep(20000);
    }
    return false;
}

#if !defined(TM_BUILDER_JOB) && !defined(TM_BITBAKE_JOB)
static bool toolchain_responds(void)
{
    int child = fork();
    if (child == 0) {
        if (chroot("/base") != 0 || chdir("/tmp") != 0 ||
            setgroups(0, NULL) != 0 || setgid(65534) != 0 ||
            setuid(65534) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(125);
#ifdef TM_BUILDER_BITBAKE_PROBE
        char *const args[] = {"python3", "/opt/poky/bitbake/bin/bitbake", "--version", NULL};
        char *const env[] = {"HOME=/tmp", "PATH=/bin", "LC_ALL=en_US.UTF-8", "LOCALE_ARCHIVE=/usr/lib/locale/locale-archive", "PYTHONDONTWRITEBYTECODE=1", NULL};
        execve("/bin/python3", args, env);
#else
        char *const args[] = {"nix", "--version", NULL};
        char *const env[] = {"HOME=/tmp", "PATH=/bin", "LC_ALL=C", "NO_COLOR=1", NULL};
        execve("/bin/nix", args, env);
#endif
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

#endif

/* Fixed transport smoke request. No guest command line comes from the host. */
static bool read_exact(int fd, void *buffer, size_t size)
{
    unsigned char *bytes = buffer;
    while (size != 0) {
        ssize_t n = read(fd, bytes, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes += n;
        size -= (size_t)n;
    }
    return true;
}

static int connect_host(void)
{
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_vm host = {.svm_family = AF_VSOCK, .svm_port = 4050,
                               .svm_cid = VMADDR_CID_HOST};
    if (connect(fd, (struct sockaddr *)&host, sizeof(host)) == 0)
        return fd;
    close(fd);
    return -1;
}

#if defined(TM_BUILDER_JOB) || defined(TM_BITBAKE_JOB)
#include "job-wire.h"
#ifdef TM_BITBAKE_JOB
#include "bitbake-job.h"
#else
#include "nix-job.h"
#endif
#else
static int read_job(void)
{
    int fd = connect_host();
    if (fd < 0)
        return -1;
    static const unsigned char header[12 + DIGEST_SIZE] = {
        'T','M','B','L','D','P','0','2', 0,0,0,11,
    };
    unsigned char actual[sizeof(header)];
    char job[11];
    if (!read_exact(fd, actual, sizeof(actual)) || memcmp(actual, header, sizeof(header)) != 0 ||
        !read_exact(fd, job, sizeof(job)) || memcmp(job, "nix-version", sizeof(job)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

#ifdef TM_BUILDER_SCRATCH_PROBE
static bool scratch_responds(void)
{
    int fd = open("/dev/vdb", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct stat meta;
    unsigned char marker[512], returned[512];
    memset(marker, 0x5a, sizeof(marker));
    bool ok = fstat(fd, &meta) == 0 && S_ISBLK(meta.st_mode) &&
              pwrite(fd, marker, sizeof(marker), 0) == (ssize_t)sizeof(marker) &&
              fsync(fd) == 0 &&
              pread(fd, returned, sizeof(returned), 0) == (ssize_t)sizeof(returned) &&
              memcmp(marker, returned, sizeof(marker)) == 0;
    close(fd);
    return ok;
}
#endif

static bool return_result(int fd)
{
    unsigned char ack;
    if (send(fd, "TMBLDOK2", 8, MSG_NOSIGNAL) != 8)
        return false;
    return read_exact(fd, &ack, 1) && ack == 0xac;
}

#endif

int main(void)
{
    /* The host must verify the image and attach its exact bytes read-only.
       These markers check compatibility, not authenticity. */
    int channel = -1;
    if (!mount_verified_base())
        perror("builder base mount");
    else if (!matches_file("/base/etc/tinymachines/builder-boot-abi", "2\n"))
        fputs("builder boot ABI mismatch\n", stderr);
#if defined(TM_BUILDER_BITBAKE_PROBE) || defined(TM_BITBAKE_JOB)
    else if (!matches_file("/base/etc/tinymachines/toolchain", "bitbake\n"))
#else
    else if (!matches_file("/base/etc/tinymachines/toolchain", "nix\n"))
#endif
        fputs("builder toolchain mismatch\n", stderr);
    else if (mount("proc", "/base/proc", "proc",
                   MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
        perror("builder proc mount");
    else if (mount("tmpfs", "/base/tmp", "tmpfs",
                   MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4M,mode=1777") != 0)
        perror("builder scratch mount");
#if defined(TM_BUILDER_JOB) || defined(TM_BITBAKE_JOB)
    else if ((channel = connect_host()) < 0 || !run_build_job(channel))
        fputs("managed builder job failed\n", stderr);
    else
        reboot(RB_POWER_OFF);
#else
    else if ((channel = read_job()) < 0)
        fputs("builder probe request refused\n", stderr);
#ifdef TM_BUILDER_BITBAKE_PROBE
    else if (mount("/dev", "/base/dev", NULL, MS_BIND, NULL) != 0)
        perror("builder device mount");
    else if (!toolchain_responds())
        fputs("builder toolchain version probe failed\n", stderr);
    else if (umount("/base/dev") != 0)
        perror("builder device unmount");
#else
    else if (!toolchain_responds())
        fputs("builder toolchain version probe failed\n", stderr);
#endif
#ifdef TM_BUILDER_SCRATCH_PROBE
    else if (!scratch_responds())
        fputs("builder scratch read/write probe failed\n", stderr);
#endif
    else if (umount("/base/tmp") == 0 && umount("/base/proc") == 0 && umount("/base") == 0) {
        if (return_result(channel))
            reboot(RB_POWER_OFF);
        fputs("builder probe result not acknowledged\n", stderr);
    }
    else
        perror("builder base unmount");
#endif
    reboot(RB_AUTOBOOT);
    return 125;
}
