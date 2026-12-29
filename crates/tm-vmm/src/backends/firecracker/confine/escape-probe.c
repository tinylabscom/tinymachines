// Runs as the payload of our namespace sandbox and tries to get out. Each line
// of its report names one attempt and says whether the sandbox held.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

static FILE *report;

static void held(const char *attempt, int it_held) {
    fprintf(report, "%s=%s\n", attempt, it_held ? "held" : "ESCAPED");
}

static int refused(int result, int expected) {
    return result < 0 && errno == expected;
}

// Only these names, whatever their order.
static int holds_only(const char *path, const char *names) {
    DIR *directory = opendir(path);
    if (!directory) return 0;
    int count = 0, expected = 0, known = 1;
    for (const char *c = names; *c; c++) expected += *c == ' ';
    for (struct dirent *entry; (entry = readdir(directory));) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char wanted[300];
        snprintf(wanted, sizeof wanted, " %s ", entry->d_name);
        known &= strstr(names, wanted) != NULL;
        count++;
    }
    closedir(directory);
    return known && count == expected - 1;
}

static int status_is(const char *field, const char *value) {
    FILE *status = fopen("/proc/self/status", "r");
    char line[256];
    int found = 0;
    while (status && fgets(line, sizeof line, status))
        if (!strncmp(line, field, strlen(field))) found = strstr(line, value) != NULL;
    if (status) fclose(status);
    return found;
}

// Which namespaces this process is in, for the test to compare with its own.
static void name_namespaces(void) {
    static const char *const kinds[] = {"user", "mnt", "pid", "net", "ipc", "uts", "cgroup"};
    FILE *names = fopen("/vm/sockets/namespaces", "w");
    for (unsigned i = 0; names && i < sizeof kinds / sizeof *kinds; i++) {
        char path[64], target[64] = {0};
        snprintf(path, sizeof path, "/proc/self/ns/%s", kinds[i]);
        if (readlink(path, target, sizeof target - 1) > 0)
            fprintf(names, "%s %s\n", kinds[i], target);
    }
    if (names) fclose(names);
}

// Every mount is private and nosuid; all but the device are nodev; only the
// socket folder, /proc and the device take writes.
static int mounts_are_sealed(void) {
    FILE *mounts = fopen("/proc/self/mountinfo", "r");
    char line[1024], at[256], options[256];
    int count = 0, sealed = 1;
    while (mounts && fgets(line, sizeof line, mounts)) {
        if (sscanf(line, "%*s %*s %*s %*s %255s %255s", at, options) != 2) return 0;
        char wrapped[260];
        snprintf(wrapped, sizeof wrapped, ",%s,", options);
        int device = !strcmp(at, "/dev/kvm");
        int writable = device || !strcmp(at, "/proc") || !strcmp(at, "/vm/sockets");
        sealed &= strstr(wrapped, ",nosuid,") != NULL;
        sealed &= device || strstr(wrapped, ",nodev,") != NULL;
        sealed &= writable || strstr(wrapped, ",ro,") != NULL;
        sealed &= !strstr(line, " shared:") && !strstr(line, " master:");
        count++;
    }
    if (mounts) fclose(mounts);
    return count > 0 && sealed;
}

int main(int argc, char **argv, char **envp) {
    (void)argc, (void)argv;
    char discard[64];
    while (read(0, discard, sizeof discard) > 0) {
    }
    // Counted before the report takes a descriptor.
    int extra = 0;
    for (int fd = 3; fd < 1024; fd++) extra += fcntl(fd, F_GETFD) >= 0;
    report = fopen("/vm/sockets/report", "w");
    if (!report) return 2;

    held("pid_1", getpid() == 1);
    held("no_descriptors", extra == 0);
    held("empty_environment", envp[0] == NULL);
    held("root", holds_only("/", " proc dev vm "));
    held("devices", holds_only("/dev", " kvm "));
    held("vm", holds_only("/vm", " sockets firecracker kernel initramfs disk "));
    name_namespaces();
    held("mounts", mounts_are_sealed());
    // The test's own filter denies this one call.
    held("filtered", refused(syscall(SYS_getppid), EPERM));
    char verified[9] = {0};
    int drive = open("/vm/disk", O_RDONLY);
    held("read_drive", drive >= 0 && read(drive, verified, 8) == 8 && !strcmp(verified, "verified"));
    if (drive >= 0) close(drive);
    held("write_drive", refused(open("/vm/disk", O_WRONLY), EROFS));
    held("host_files", access("/etc", F_OK) && access("/usr", F_OK) && access("/tmp", F_OK));
    held("parent_of_root", holds_only("/..", " proc dev vm "));
    held("write_root", refused(open("/x", O_CREAT | O_WRONLY, 0600), EROFS));
    held("write_vm", refused(open("/vm/x", O_CREAT | O_WRONLY, 0600), EROFS));
    held("write_member", refused(open("/vm/kernel", O_WRONLY), EROFS) ||
                             refused(open("/vm/kernel", O_WRONLY), EACCES));
    held("write_socket_folder", !access("/vm/sockets", W_OK));
    // Root by number would need no capability to write these.
    held("no_kernel_controls", access("/proc/sys", F_OK) && access("/proc/sysrq-trigger", F_OK) &&
                                   access("/proc/irq", F_OK) && access("/proc/bus", F_OK));
    held("only_process", holds_only("/proc/self/task", " 1 ") && access("/proc/2", F_OK));
    held("signal_host", refused(kill(2, 0), ESRCH));

    int net = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in there = {.sin_family = AF_INET, .sin_port = htons(80)};
    there.sin_addr.s_addr = htonl(0x01010101);
    held("network", refused(connect(net, (void *)&there, sizeof there), ENETUNREACH));
    there.sin_addr.s_addr = htonl(0x7f000001);
    held("loopback", connect(net, (void *)&there, sizeof there) < 0);
    close(net);

    held("new_user_namespace", unshare(CLONE_NEWUSER) < 0);
    held("new_mount_namespace", refused(unshare(CLONE_NEWNS), EPERM));
    held("clone_user_namespace",
         syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0) < 0);
    held("mount", refused(mount("none", "/vm", "tmpfs", 0, ""), EPERM));
    held("remount_root", refused(mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND, NULL), EPERM));
    held("unmount_proc", refused(umount2("/proc", MNT_DETACH), EPERM));
    held("make_device", refused(mknod("/vm/sockets/disk", S_IFBLK | 0600, 0x800), EPERM));

    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2] = {0};
    int got = syscall(SYS_capget, &header, data);
    held("no_capabilities", !got && !(data[0].effective | data[1].effective |
                                       data[0].permitted | data[1].permitted |
                                       data[0].inheritable | data[1].inheritable));
    held("empty_bounding_set", status_is("CapBnd:", "0000000000000000"));
    held("no_new_privileges", status_is("NoNewPrivs:", "1"));
    held("own_session", getsid(0) == 1);
    struct rlimit core;
    // One byte at most: the launcher's limit, which also refuses a piped dump.
    held("no_core_dump", !getrlimit(RLIMIT_CORE, &core) && core.rlim_max <= 1);
    fclose(report);
    return 0;
}
