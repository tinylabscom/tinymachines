/* TinyMachines development PID 1. No shell. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/dm-ioctl.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/if_alg.h>
#include <linux/random.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/vm_sockets.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <poll.h>
#include <signal.h>
#include <zlib.h>
#include "mailbox-app.h"

enum { host_port = 4050, max_app_bytes = 4 * 1024 * 1024, hash_bytes = 48 };
static const unsigned char boot_magic[] = "TMBOOT02";
static const unsigned char ready[] = "TMREADY2";

/* A host that restored this guest from a snapshot sends this before the app. */
static const unsigned char seed_magic[] = "TMSEED01";
static const unsigned char seeded[] = "TMSEEDED";

static int read_exact(int fd, unsigned char *dst, size_t remaining)
{
    while (remaining != 0) {
        ssize_t count = read(fd, dst, remaining);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        dst += count;
        remaining -= (size_t)count;
    }
    return 0;
}

static int send_exact(int fd, const unsigned char *src, size_t remaining, int flags)
{
    while (remaining != 0) {
        ssize_t count = send(fd, src, remaining, flags | MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        src += count;
        remaining -= (size_t)count;
    }
    return 0;
}

static int write_exact(int fd, const unsigned char *src, size_t remaining)
{
    while (remaining != 0) {
        ssize_t count = write(fd, src, remaining);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        src += count;
        remaining -= (size_t)count;
    }
    return 0;
}

static int host_channel(void)
{
    const struct sockaddr_vm address = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = host_port,
    };
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) == 0)
        return fd;
    close(fd);
    return -1;
}

static int sha384_operation(void)
{
    const struct sockaddr_alg address = {
        .salg_family = AF_ALG, .salg_type = "hash", .salg_name = "sha384",
    };
    int fd = socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int operation = -1;
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) == 0)
        operation = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
    close(fd);
    return operation;
}

/* Every guest restored from one snapshot starts with the same random state and
 * clock. Replace both with the host's before anything can use them, then say so.
 * The host sends no app until it hears that. */
static int reseed(int channel)
{
    const char *path = "/tm-random";
    unsigned char now[8];
    struct {
        int entropy_count;
        int buf_size;
        unsigned char buf[48];
    } seed = { .entropy_count = 256, .buf_size = sizeof(seed.buf) };
    if (read_exact(channel, seed.buf, sizeof(seed.buf)) != 0 ||
        read_exact(channel, now, sizeof(now)) != 0 ||
        mknod(path, S_IFCHR | 0600, makedev(1, 8)) != 0)
        return -1;
    int random = open(path, O_RDWR | O_CLOEXEC);
    int result = random >= 0 && unlink(path) == 0 && ioctl(random, RNDADDENTROPY, &seed) == 0 &&
                 ioctl(random, RNDRESEEDCRNG) == 0 ? 0 : -1;
    explicit_bzero(&seed, sizeof(seed));
    if (random >= 0)
        close(random);
    uint64_t nanos = 0;
    for (size_t i = 0; i < sizeof(now); ++i)
        nanos = nanos << 8 | now[i];
    const struct timespec time = {
        .tv_sec = (time_t)(nanos / 1000000000), .tv_nsec = (long)(nanos % 1000000000),
    };
    if (result != 0 || clock_settime(CLOCK_REALTIME, &time) != 0)
        return -1;
    return send_exact(channel, seeded, sizeof(seeded) - 1, 0);
}

/* What to run inside an image's filesystem, as the host describes it: all integers
 * big-endian, every string ending in NUL:
 * "TMIMAGE1" | u32 uid | u32 gid | u16 argc | u16 envc | cwd | argv | env
 * A pack's application is the same record under "TMRUN01\0": it runs as any
 * program does, so its IDs and directory are unused. "TMFILE1\0" is that record
 * with a path and then the bytes of a file to write there. */
struct image_launch {
    uint32_t uid, gid;
    char *cwd;
    char **argv, **envp; /* one allocated list, each half ended by a NULL */
    const char *path;    /* where a carried file goes, else NULL */
    size_t file_size;    /* of that file, the record's last bytes */
};

/* 0, or -1 if the record breaks the format. Pointers point into `bytes`. */
static int parse_launch(const char *magic, unsigned char *bytes, size_t size,
                        struct image_launch *out)
{
    enum { head = 8 + 4 + 4 + 2 + 2 };
    if (size < head || size > max_app_bytes || memcmp(bytes, magic, 8) != 0)
        return -1;
    uint32_t argc = (uint32_t)bytes[16] << 8 | bytes[17];
    uint32_t envc = (uint32_t)bytes[18] << 8 | bytes[19];
    if (argc == 0 || (size_t)argc + envc >= size - head) /* each takes a byte */
        return -1;
    memset(out, 0, sizeof(*out)); /* the lists end in NULL */
    out->uid = (uint32_t)bytes[8] << 24 | (uint32_t)bytes[9] << 16 |
               (uint32_t)bytes[10] << 8 | bytes[11];
    out->gid = (uint32_t)bytes[12] << 24 | (uint32_t)bytes[13] << 16 |
               (uint32_t)bytes[14] << 8 | bytes[15];
    /* setresuid and setresgid read -1 as "leave unchanged": it would stay root. */
    if (out->uid == UINT32_MAX || out->gid == UINT32_MAX)
        return -1;
    char **list = calloc((size_t)argc + envc + 2, sizeof(*list));
    if (list == NULL)
        return -1;
    out->argv = list;
    out->envp = list + argc + 1;
    size_t at = head;
    for (uint32_t i = 0; i < 1 + argc + envc; i++) {
        unsigned char *end = memchr(bytes + at, '\0', size - at);
        if (end == NULL) {
            free(list);
            return -1;
        }
        char *string = (char *)bytes + at;
        if (i == 0)
            out->cwd = string;
        else if (i <= argc)
            out->argv[i - 1] = string;
        else
            out->envp[i - 1 - argc] = string;
        at = (size_t)(end - bytes) + 1;
    }
    if (out->cwd != NULL && out->cwd[0] == '/') {
        if (memcmp(magic, "TMFILE1", 8) != 0) {
            if (at == size)
                return 0;
        } else {
            unsigned char *end = memchr(bytes + at, '\0', size - at);
            if (end != NULL && (size_t)(end - bytes) + 1 < size) {
                out->path = (char *)bytes + at;
                out->file_size = size - (size_t)(end - bytes) - 1;
                return 0;
            }
        }
    }
    free(list);
    return -1;
}

/* The record in `fd`, parsed where it is mapped. */
static int load_launch(const char *magic, int fd, struct image_launch *out)
{
    struct stat file;
    if (fstat(fd, &file) != 0 || file.st_size <= 0 || file.st_size > max_app_bytes)
        return -1;
    void *bytes = mmap(NULL, (size_t)file.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    return bytes == MAP_FAILED ? -1 :
           parse_launch(magic, bytes, (size_t)file.st_size, out);
}

/* Where a `#!` program is also kept. Linux cannot run a script from the
 * close-on-exec memory file, and interpreters need a path they can resolve. */
#ifndef SCRIPT_PATH
#define SCRIPT_PATH "/app"
#endif

/* Where a file for a pack's program is kept. */
#ifndef FILE_ROOT
#define FILE_ROOT "/tmp"
#endif

/* `FILE_ROOT/NAME` with one plain name, so the file cannot land anywhere else. */
static int file_path(const char *path)
{
    static const char root[] = FILE_ROOT "/";
    if (strncmp(path, root, sizeof(root) - 1) != 0)
        return 0;
    const char *name = path + sizeof(root) - 1;
    return *name != '\0' && strchr(name, '/') == NULL && strcmp(name, ".") != 0 &&
           strcmp(name, "..") != 0;
}

/* Copy a verified script, or the file a record carries, to where its own user
 * can read it but never change it. */
static int keep_script(int app, size_t size)
{
    char magic[8] = { 0 };
    ssize_t got = pread(app, magic, sizeof(magic), 0);
    const char *path = SCRIPT_PATH;
    off_t at = 0;
    mode_t mode = 0555;
    if (got == (ssize_t)sizeof(magic) && memcmp(magic, "TMFILE1", sizeof(magic)) == 0) {
        struct image_launch launch;
        if (load_launch("TMFILE1", app, &launch) != 0)
            return -1;
        path = launch.path;
        at = (off_t)(size - launch.file_size);
        if (strcmp(path, SCRIPT_PATH) != 0) {
            if (!file_path(path))
                return -1;
            mode = 0444;
        } else if (pread(app, magic, 2, at) != 2 || memcmp(magic, "#!", 2) != 0) {
            return -1;
        }
    } else if (got < 2 || memcmp(magic, "#!", 2) != 0) {
        return 0;
    }
    int file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (file < 0)
        return -1;
    while ((size_t)at < size && sendfile(file, app, &at, size - (size_t)at) > 0)
        ;
    int result = (size_t)at == size && fchmod(file, mode) == 0 ? 0 : -1;
    return close(file) == 0 ? result : -1;
}

/* Volumes. Before the app, a host that attached disks sends
 * "TMVOLS01" | u8 count, then for each: u8 disk index | u8 format | u8 path
 * length | path | 64-byte key, and waits for "TMVOLSOK". Each disk holds ext4
 * on dm-crypt, so the host only ever sees ciphertext. */
static const unsigned char volume_magic[] = "TMVOLS01";
static const unsigned char volumes_mounted[] = "TMVOLSOK";
enum { volume_key_bytes = 64, max_volumes = 8 };

#ifndef VOLUME_ROOT
#define VOLUME_ROOT "/data"
#endif
/* The disk with the given index, and the formatter a formatting launch adds. */
#ifndef VOLUME_DISK
#define VOLUME_DISK "/dev/vd%c"
/* A lookup, so no byte from the wire ends up in the path. */
#define VOLUME_DISK_NAME(index) ("abcdefghijklmnopqrstuvwxyz"[index])
#endif
#ifndef VOLUME_FORMATTER
#define VOLUME_FORMATTER "/mke2fs"
#endif

static int mount_processes(void);

/* Below VOLUME_ROOT, already normal, and with nothing /proc/self/mounts escapes. */
static int volume_path(const char *path)
{
    static const char root[] = VOLUME_ROOT;
    if (strncmp(path, root, sizeof(root) - 1) != 0 || path[sizeof(root) - 1] != '/')
        return 0;
    for (const char *at = path; *at != '\0'; at++)
        if ((unsigned char)*at <= ' ' || *at == '\\')
            return 0;
    for (const char *at = path + sizeof(root) - 1; *at != '\0';) {
        const char *name = at + 1;
        size_t length = strcspn(name, "/");
        if (length == 0 || (length == 1 && name[0] == '.') ||
            (length == 2 && name[0] == '.' && name[1] == '.'))
            return 0;
        at = name + length;
    }
    return 1;
}

/* One volume over another would hide it, and what is then at the hidden path is
 * the upper volume's content, possibly a link. */
static int overlap(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b), least = la < lb ? la : lb;
    const char *longer = la < lb ? b : a;
    return strncmp(a, b, least) == 0 && (longer[least] == '\0' || longer[least] == '/');
}

/* Make each directory on the way to `path`, following no link. */
static int make_directories(const char *path)
{
    char part[256];
    size_t size = strlen(path);
    if (size >= sizeof(part))
        return -1;
    for (size_t end = 1; end <= size; end++) {
        if (path[end] != '/' && path[end] != '\0')
            continue;
        memcpy(part, path, end);
        part[end] = '\0';
        struct stat found;
        if ((mkdir(part, 0755) != 0 && errno != EEXIST) || lstat(part, &found) != 0 ||
            !S_ISDIR(found.st_mode))
            return -1;
    }
    return 0;
}

union dm_request {
    struct dm_ioctl io;
    unsigned char bytes[1024];
};

static void dm_prepare(union dm_request *request, const char *name)
{
    memset(request, 0, sizeof(*request));
    request->io.version[0] = DM_VERSION_MAJOR;
    request->io.data_size = sizeof(*request);
    request->io.data_start = sizeof(request->io);
    snprintf(request->io.name, sizeof(request->io.name), "%s", name);
}

/* Put dm-crypt over `disk` and write the path of the plain device to `plain`. */
static int open_encrypted(const char *disk, int index, const unsigned char *key,
                          char *plain, size_t plain_size)
{
    uint64_t bytes = 0;
    int device = open(disk, O_RDONLY | O_CLOEXEC);
    int result = device >= 0 && ioctl(device, BLKGETSIZE64, &bytes) == 0 ? 0 : -1;
    if (device >= 0)
        close(device);
    int control = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    char name[DM_NAME_LEN];
    snprintf(name, sizeof(name), "tm-volume-%d", index);
    union dm_request request;
    dm_prepare(&request, name);
    if (result != 0 || control < 0 || ioctl(control, DM_DEV_CREATE, &request) != 0)
        goto failed;
    unsigned int number = minor(request.io.dev);

    dm_prepare(&request, name);
    request.io.target_count = 1;
    struct dm_target_spec *target = (void *)(request.bytes + sizeof(request.io));
    char *table = (char *)(target + 1);
    target->length = bytes / 512;
    snprintf(target->target_type, sizeof(target->target_type), "crypt");
    char hex[2 * volume_key_bytes + 1];
    for (int i = 0; i < volume_key_bytes; i++)
        snprintf(hex + 2 * i, 3, "%02x", key[i]);
    int written = snprintf(table, (size_t)(request.bytes + sizeof(request.bytes) -
                                           (unsigned char *)table),
                           "aes-xts-plain64 %s 0 %s 0 1 sector_size:4096", hex, disk);
    result = written > 0 && table + written < (char *)request.bytes + sizeof(request.bytes) &&
             ioctl(control, DM_TABLE_LOAD, &request) == 0 ? 0 : -1;
    explicit_bzero(hex, sizeof(hex));
    explicit_bzero(&request, sizeof(request));
    dm_prepare(&request, name); /* with no flags, this resumes */
    if (result != 0 || ioctl(control, DM_DEV_SUSPEND, &request) != 0)
        goto failed;
    close(control);
    int size = snprintf(plain, plain_size, "/dev/dm-%u", number);
    return size > 0 && (size_t)size < plain_size ? 0 : -1;

failed:
    if (control >= 0)
        close(control);
    return -1;
}

static int format_volume(const char *device)
{
    pid_t child = fork();
    if (child == 0) {
        execl(VOLUME_FORMATTER, "mke2fs", "-q", "-F", "-t", "ext4", device, (char *)NULL);
        _exit(127);
    }
    int status;
    pid_t ended;
    do {
        ended = waitpid(child, &status, 0);
    } while (ended < 0 && errno == EINTR);
    return child > 0 && ended == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* The host alone says whether to format: with a wrong key a formatted volume
 * looks blank, so what is on the disk never decides. */
static int mount_volume(int index, int format, const char *path, const unsigned char *key)
{
    char disk[64], plain[64];
    if (index < 0 || index >= 26)
        return -1;
    int size = snprintf(disk, sizeof(disk), VOLUME_DISK, VOLUME_DISK_NAME(index));
    if (size < 0 || (size_t)size >= sizeof(disk) || !volume_path(path) ||
        open_encrypted(disk, index, key, plain, sizeof(plain)) != 0 ||
        (format && format_volume(plain) != 0) || make_directories(path) != 0 ||
        mount(plain, path, "ext4", MS_NOSUID | MS_NODEV, NULL) != 0 ||
        unlink(disk) != 0 || unlink(plain) != 0)
        return -1;
    return 0;
}

static int mount_volumes(int channel)
{
    unsigned char count;
    if (read_exact(channel, &count, 1) != 0 || count == 0 || count > max_volumes ||
        (access("/dev/mapper/control", F_OK) != 0 &&
         ((mkdir("/dev", 0755) != 0 && errno != EEXIST) ||
          mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, NULL) != 0)) ||
        (access("/proc/self/mounts", F_OK) != 0 && mount_processes() != 0))
        return -1;
    char paths[max_volumes][256] = { { 0 } };
    for (int i = 0; i < count; i++) {
        unsigned char head[3], key[volume_key_bytes];
        char *path = paths[i];
        int result = read_exact(channel, head, sizeof(head)) == 0 && head[1] <= 1 &&
                     read_exact(channel, (unsigned char *)path, head[2]) == 0 &&
                     read_exact(channel, key, sizeof(key)) == 0 &&
                     strlen(path) == head[2] ? 0 : -1;
        for (int other = 0; other < i; other++)
            if (overlap(paths[other], path))
                result = -1;
        if (result == 0)
            result = mount_volume(head[0], head[1], path, key);
        explicit_bzero(key, sizeof(key));
        if (result != 0)
            return -1;
    }
    return send_exact(channel, volumes_mounted, sizeof(volumes_mounted) - 1, 0);
}

/* Call `act` on every mounted volume. With none, there may be no /proc at all. */
static int for_each_volume(int (*act)(const char *path, uid_t user), uid_t user)
{
    if (access(VOLUME_ROOT, F_OK) != 0)
        return 0;
    FILE *mounts = fopen("/proc/self/mounts", "re");
    if (mounts == NULL)
        return -1;
    char line[1024], path[256];
    int result = 0;
    while (fgets(line, sizeof(line), mounts) != NULL)
        if (sscanf(line, "%*s %255s", path) == 1 && volume_path(path) && act(path, user) != 0)
            result = -1;
    return fclose(mounts) == 0 ? result : -1;
}

static int give_to(const char *path, uid_t user)
{
    int directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int result = directory >= 0 ? fchown(directory, user, user) : -1;
    if (directory >= 0)
        close(directory);
    return result;
}

static int unmount(const char *path, uid_t unused)
{
    (void)unused;
    return umount2(path, UMOUNT_NOFOLLOW);
}

/* Every program has exited: leave each file system clean before the reset. */
static int release_volumes(void)
{
    /* sync() flushes everything, which costs time where there is nothing to release. */
    if (access(VOLUME_ROOT, F_OK) != 0)
        return 0;
    int result = for_each_volume(unmount, 0);
    sync();
    return result;
}

static int receive_app(int channel)
{
    unsigned char header[8 + 4 + hash_bytes];
    if (read_exact(channel, header, 8) != 0)
        return -1;
    if (memcmp(header, seed_magic, 8) == 0 &&
        (reseed(channel) != 0 || read_exact(channel, header, 8) != 0))
        return -1;
    if (memcmp(header, volume_magic, 8) == 0 &&
        (mount_volumes(channel) != 0 || read_exact(channel, header, 8) != 0))
        return -1;
    if (memcmp(header, boot_magic, 8) != 0 ||
        read_exact(channel, header + 8, sizeof(header) - 8) != 0)
        return -1;
    uint32_t size = ((uint32_t)header[8] << 24) | ((uint32_t)header[9] << 16) |
                    ((uint32_t)header[10] << 8) | header[11];
    if (size == 0 || size > max_app_bytes)
        return -1;

    int app = memfd_create("app", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (app < 0)
        return -1;
    int hash = sha384_operation();
    if (hash < 0)
        goto error;
    /* Receive into the file's own memory, and hash what has arrived from there. */
    unsigned char *bytes = MAP_FAILED;
    if (ftruncate(app, size) == 0)
        bytes = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, app, 0);
    if (bytes == MAP_FAILED)
        goto hash_error;
    for (size_t done = 0; done != size;) {
        ssize_t count = read(channel, bytes + done, size - done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0 || send_exact(hash, bytes + done, (size_t)count, MSG_MORE) != 0)
            goto hash_error;
        done += (size_t)count;
    }
    /* The file cannot be sealed while it is mapped for writing. */
    if (munmap(bytes, size) != 0)
        goto hash_error;
    unsigned char digest[hash_bytes];
    ssize_t hashed;
    do {
        hashed = read(hash, digest, sizeof(digest));
    } while (hashed < 0 && errno == EINTR);
    if (hashed != (ssize_t)sizeof(digest) || memcmp(digest, header + 12, sizeof(digest)) != 0 ||
        fcntl(app, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) != 0)
        goto hash_error;
    close(hash);
    hash = -1;
    if (keep_script(app, size) != 0)
        goto error;
    return app;

hash_error:
    close(hash);
error:
    close(app);
    return -1;
}

static int drop_guest_privileges(void)
{
    return setgroups(0, NULL) == 0 && setresgid(65534, 65534, 65534) == 0 &&
           setresuid(65534, 65534, 65534) == 0 &&
           prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 ? 0 : -1;
}

/* The guest has no `env` program and no PATH, so for `#!/usr/bin/env NAME` run
 * NAME from the first pack that has it, in the signed order. */
#ifndef SOFTWARE_ROOT
#define SOFTWARE_ROOT "/software"
#endif

static void exec_env_script(char *const argv[], char *const env[])
{
    static const char prefix[] = "#!/usr/bin/env ";
    char line[256] = { 0 };
    int fd = open(SCRIPT_PATH, O_RDONLY | O_CLOEXEC);
    ssize_t count = fd < 0 ? -1 : read(fd, line, sizeof(line) - 1);
    if (fd >= 0)
        close(fd);
    const char *packs = getenv("TM_SOFTWARE");
    if (count < 0 || packs == NULL || strncmp(line, prefix, sizeof(prefix) - 1) != 0)
        return;
    char *name = line + sizeof(prefix) - 1;
    char *end = strchr(name, '\n');
    if (end == NULL)
        return;
    *end = '\0';
    /* One plain command name: no options and no path. */
    if (*name == '\0' || strpbrk(name, " \t\r/") != NULL)
        return;
    size_t argc = 0;
    while (argv[argc] != NULL)
        argc++;
    /* NAME, the script, then what the script was given. */
    char **args = calloc(argc + 2, sizeof(*args));
    if (args == NULL || argc == 0)
        return;
    args[1] = (char *)SCRIPT_PATH;
    memcpy(args + 2, argv + 1, (argc - 1) * sizeof(*args));
    while (*packs != '\0') {
        size_t length = strcspn(packs, ",");
        static const char *const places[] = { "usr/bin", "bin" };
        for (int i = 0; i < 2; i++) {
            char path[512];
            int size = snprintf(path, sizeof(path), SOFTWARE_ROOT "/%.*s/%s/%s",
                                (int)length, packs, places[i], name);
            if (size < 0 || (size_t)size >= sizeof(path))
                return;
            args[0] = path;
            execve(path, args, env);
        }
        packs += length + (packs[length] == ',');
    }
}

#ifndef GUEST_AUDIT_ARCH
#ifdef __x86_64__
#define GUEST_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define GUEST_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "no syscall table for this architecture"
#endif
#endif

/* The app gets no new vsock: only PID 1 and the relay talk to the host. An
 * inherited descriptor is not revoked, so the app is given none. io_uring can
 * create sockets without the socket call, so it is refused outright. */
static int deny_vsock(void)
{
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(value) BPF_STMT(BPF_RET | BPF_K, value)
#define IF(test, value, yes, no) BPF_JUMP(BPF_JMP | test | BPF_K, value, yes, no)
    struct sock_filter filter[] = {
        LOAD(arch),
        IF(BPF_JEQ, GUEST_AUDIT_ARCH, 1, 0),
        RETURN(SECCOMP_RET_KILL_PROCESS),
        LOAD(nr),
#ifdef __x86_64__
        /* x32 calls share the audit architecture and have their own numbers. */
        IF(BPF_JGE, __X32_SYSCALL_BIT, 0, 1),
        RETURN(SECCOMP_RET_ERRNO | ENOSYS),
#endif
        IF(BPF_JEQ, SYS_io_uring_setup, 0, 1),
        RETURN(SECCOMP_RET_ERRNO | ENOSYS),
        IF(BPF_JEQ, SYS_socket, 1, 0),
        IF(BPF_JEQ, SYS_socketpair, 0, 3),
        LOAD(args[0]), /* the family is an int: the low word, on both CPUs */
        IF(BPF_JEQ, AF_VSOCK, 0, 1),
        RETURN(SECCOMP_RET_ERRNO | EAFNOSUPPORT),
        RETURN(SECCOMP_RET_ALLOW),
    };
#undef IF
#undef RETURN
#undef LOAD
    struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}

/* The verified disk an image program sees as `/`, and where its root is built. */
#ifndef IMAGE_ROOT
#define IMAGE_ROOT SOFTWARE_ROOT "/root"
#endif
#ifndef IMAGE_WORK
#define IMAGE_WORK "/image"
#endif

static int is_image_launch(int fd)
{
    char magic[8];
    return pread(fd, magic, sizeof(magic), 0) == sizeof(magic) &&
           memcmp(magic, "TMIMAGE1", sizeof(magic)) == 0;
}

/* Mount a new filesystem. The image may have the directory already, but not as a
 * link, which would put the mount somewhere else. */
static int mount_new(const char *type, const char *at, unsigned long flags, const char *options)
{
    struct stat found;
    return (mkdir(at, 0755) == 0 || errno == EEXIST) && lstat(at, &found) == 0 &&
           S_ISDIR(found.st_mode) && mount(type, at, type, flags, options) == 0 ? 0 : -1;
}

/* A root program could otherwise change the kernel for the whole guest. */
static int make_read_only(const char *path)
{
    if (mount(path, path, NULL, MS_BIND, NULL) != 0)
        return errno == ENOENT ? 0 : -1;
    return mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY |
                 MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
}

/* Make `/` a writable in-memory layer over the image. Runs in its own namespaces. */
static int enter_image_root(void)
{
    static const struct { const char *path; unsigned int minor; } devices[] = {
        { "dev/null", 3 }, { "dev/zero", 5 }, { "dev/full", 7 },
        { "dev/random", 8 }, { "dev/urandom", 9 },
    };
    static const char *const links[][2] = {
        { "/proc/self/fd", "dev/fd" }, { "/proc/self/fd/0", "dev/stdin" },
        { "/proc/self/fd/1", "dev/stdout" }, { "/proc/self/fd/2", "dev/stderr" },
    };
    static const char *const fixed[] = {
        "proc/sys", "proc/sysrq-trigger", "proc/bus", "proc/fs", "proc/irq",
    };
    umask(0);
    if (mount_new("tmpfs", IMAGE_WORK, MS_NOSUID | MS_NODEV, NULL) != 0 ||
        mkdir(IMAGE_WORK "/upper", 0755) != 0 || mkdir(IMAGE_WORK "/work", 0755) != 0 ||
        mount_new("overlay", IMAGE_WORK "/root", MS_NOSUID | MS_NODEV, "lowerdir=" IMAGE_ROOT
                  ",upperdir=" IMAGE_WORK "/upper,workdir=" IMAGE_WORK "/work") != 0 ||
        chdir(IMAGE_WORK "/root") != 0 ||
        mount_new("proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0 ||
        mount_new("tmpfs", "dev", MS_NOSUID | MS_NOEXEC, "mode=0755") != 0 ||
        mount_new("tmpfs", "dev/shm", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0 ||
        mount_new("tmpfs", "tmp", MS_NOSUID | MS_NODEV, "mode=1777") != 0)
        return -1;
    struct stat data;
    if (stat(VOLUME_ROOT, &data) == 0 &&
        ((mkdir("data", 0755) != 0 && errno != EEXIST) || lstat("data", &data) != 0 ||
         !S_ISDIR(data.st_mode) || mount(VOLUME_ROOT, "data", NULL, MS_BIND | MS_REC, NULL) != 0))
        return -1;
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++)
        if (make_read_only(fixed[i]) != 0)
            return -1;
    for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++)
        if (mknod(devices[i].path, S_IFCHR | 0666, makedev(1, devices[i].minor)) != 0)
            return -1;
    for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++)
        if (symlink(links[i][0], links[i][1]) != 0)
            return -1;
    umask(022);
    return mount(".", "/", NULL, MS_MOVE, NULL) == 0 && chroot(".") == 0 ? 0 : -1;
}

/* Give up everything an ordinary container's program does without, then run it. */
static void exec_image_program(const struct image_launch *launch)
{
    const uint32_t kept = 1u << CAP_CHOWN | 1u << CAP_DAC_OVERRIDE | 1u << CAP_FOWNER |
                          1u << CAP_FSETID | 1u << CAP_KILL | 1u << CAP_SETGID |
                          1u << CAP_SETUID | 1u << CAP_SETPCAP | 1u << CAP_NET_BIND_SERVICE;
    const uint32_t held = launch->uid == 0 ? kept : 0;
    struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
    const struct __user_cap_data_struct data[2] = { { held, held, 0 } };
    /* The relay's pipes are root's, so another user could not open /dev/stdout. */
    for (int fd = 0; fd <= 2; fd++) {
        struct stat file;
        if (fstat(fd, &file) != 0 ||
            (S_ISFIFO(file.st_mode) && fchown(fd, launch->uid, launch->gid) != 0))
            _exit(126);
    }
    /* Every capability this kernel knows, including any newer than this code. */
    for (int cap = 0; prctl(PR_CAPBSET_READ, cap, 0, 0, 0) >= 0; cap++)
        if ((cap > 31 || (kept >> cap & 1) == 0) && prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0)
            _exit(126);
    if (setgroups(0, NULL) != 0 || setresgid(launch->gid, launch->gid, launch->gid) != 0 ||
        setresuid(launch->uid, launch->uid, launch->uid) != 0 ||
        syscall(SYS_capset, &header, data) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || deny_vsock() != 0 ||
        chdir(launch->cwd) != 0)
        _exit(126);
    environ = (char **)launch->envp; /* execvp finds argv[0] on this PATH */
    execvp(launch->argv[0], launch->argv);
    _exit(errno == ENOENT ? 127 : 126);
}

/* PID 1 of the program's namespace. Its exit kills every process the
 * program left. What outlives a process, such as shared memory and mounts, goes
 * with the IPC and mount namespaces, whose last process is exec_image's. */
static void run_image_init(const struct image_launch *launch, int result)
{
    /* A session of its own: a signal to the program's process group would
     * otherwise reach the relay, which no PID namespace prevents. */
    if (setsid() < 0 || prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || enter_image_root() != 0)
        _exit(126);
    pid_t program = fork();
    if (program == 0)
        exec_image_program(launch);
    int status;
    pid_t ended;
    do {
        ended = wait(&status);
    } while (ended != program && (ended > 0 || errno == EINTR));
    _exit(program > 0 && ended == program &&
          write_exact(result, (const unsigned char *)&status, sizeof(status)) == 0 ? 0 : 126);
}

/* Run the program with the image as its root and end as it ended. */
static void exec_image(const struct image_launch *launch)
{
    int ends[2], status;
    /* The namespace init is a copy of the relay, so the program may not read it. */
    if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        pipe2(ends, O_CLOEXEC) != 0 || unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC) != 0 ||
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        _exit(126);
    pid_t init = fork();
    if (init == 0)
        run_image_init(launch, ends[1]);
    close(ends[1]);
    int ended = init > 0 && read_exact(ends[0], (unsigned char *)&status, sizeof(status)) == 0;
    /* Until every process in the namespace is gone. */
    while (init > 0 && waitpid(init, NULL, 0) < 0 && errno == EINTR)
        ;
    if (!ended)
        _exit(126);
    if (WIFEXITED(status))
        _exit(WEXITSTATUS(status));
    /* The namespace's init cannot die by a signal it sends itself; this can. */
    signal(WTERMSIG(status), SIG_DFL);
    raise(WTERMSIG(status));
    _exit(126);
}

/* Start the script `keep_script` wrote. */
static void exec_script(char *const argv[], char *const env[])
{
    exec_env_script(argv, env);
    execve(SCRIPT_PATH, argv, env);
}

static void exec_app(int fd)
{
    if (is_image_launch(fd)) {
        struct image_launch launch;
        if (load_launch("TMIMAGE1", fd, &launch) != 0)
            _exit(126);
        exec_image(&launch);
    }
    char *const args[] = { "app", NULL };
    char *const env[] = { NULL };
    if (deny_vsock() != 0)
        _exit(126); /* never unfiltered */
    char magic[8];
    ssize_t got = pread(fd, magic, sizeof(magic), 0);
    const char *record = got != (ssize_t)sizeof(magic) ? NULL :
                         memcmp(magic, "TMRUN01", sizeof(magic)) == 0 ? "TMRUN01" :
                         memcmp(magic, "TMFILE1", sizeof(magic)) == 0 ? "TMFILE1" : NULL;
    if (record != NULL) {
        static const char root[] = SOFTWARE_ROOT "/";
        struct image_launch launch;
        if (load_launch(record, fd, &launch) == 0) {
            if (launch.path != NULL && strcmp(launch.path, SCRIPT_PATH) == 0)
                exec_script(launch.argv, launch.envp);
            else if (strncmp(launch.argv[0], root, sizeof(root) - 1) == 0)
                execve(launch.argv[0], launch.argv, launch.envp);
        }
        _exit(126); /* a record is never started any other way */
    }
    /* Use the syscall directly: the relay does not require /proc or a libc wrapper. */
    syscall(SYS_execveat, fd, "", args, env, AT_EMPTY_PATH);
    /* Only a script has this file; anything else that failed still fails. */
    exec_script(args, env);
    _exit(126);
}

static int await_host(int channel, unsigned char expected)
{
    unsigned char ack;
    return send_exact(channel, ready, sizeof(ready) - 1, 0) == 0 &&
           read_exact(channel, &ack, 1) == 0 && ack == expected ? 0 : -1;
}


/* Wire ABI: crates/tm-contract/src/{frame,mailbox}.rs. */
enum {
    delivered = 3, acknowledged = 4, reply = 5, exited = 6,
    stdout_data = 7, stdout_end = 9,
    peer_call = 11, peer_cast = 12, peer_reply = 13, peer_status = 14,
    envelope_header = 41, frame_header = 5, frame_version = 1,
    max_decoded = 65536, max_frame = 66565, max_output = 4096,
};
_Static_assert(max_app_body + envelope_header == max_decoded, "app body bound");

static unsigned char frame[4 + max_frame];
static unsigned char input[max_decoded + 1];
static unsigned char output[max_decoded];
static unsigned char effect_response[max_decoded + 1];

/* Returns 1 for a complete invocation, 0 for clean carrier EOF, -1 on error, and
 * 2 for the host's word to hold: a length no frame can have. */
static int read_envelope(int channel, unsigned char *message, size_t *length)
{
    ssize_t n;
    do {
        n = read(channel, frame, 1);
    } while (n < 0 && errno == EINTR);
    if (n <= 0)
        return (int)n;
    if (read_exact(channel, frame + 1, 3) != 0)
        return -1;
    uint32_t size = load_be32(frame);
    if (size == UINT32_MAX)
        return 2;
    if (size <= frame_header || size > max_frame ||
        read_exact(channel, frame, frame_header) != 0 || frame[0] != frame_version)
        return -1;
    uint32_t decoded = load_be32(frame + 1);
    if (decoded < envelope_header || decoded > max_decoded ||
        read_exact(channel, frame + frame_header, size - frame_header) != 0)
        return -1;

    z_stream stream = {
        .next_in = frame + frame_header, .avail_in = size - frame_header,
        .next_out = message, .avail_out = decoded + 1,
    };
    if (inflateInit(&stream) != Z_OK)
        return -1;
    int valid = inflate(&stream, Z_FINISH) == Z_STREAM_END &&
                stream.avail_in == 0 && stream.total_out == decoded;
    inflateEnd(&stream);
    if (!valid || memcmp(message + 17, "\0\0\0\0\0\0\0\0", 8) == 0)
        return -1;
    *length = decoded;
    return 1;
}

static int read_submission(int channel, size_t *length)
{
    int result = read_envelope(channel, input, length);
    if (result != 1)
        return result;
    if (input[0] != app_call && input[0] != app_cast && input[0] != app_run)
        return -1;
    memcpy(output + 1, input + 1, envelope_header - 1);
    return 1;
}

/* Body is prepared in output after the retained correlation header. */
static int report(int channel, unsigned char tag, size_t body_length)
{
    size_t length = envelope_header + body_length;
    uLongf compressed = max_frame - frame_header;
    output[0] = tag;
    if (compress2(frame + 4 + frame_header, &compressed, output, length,
                  Z_BEST_SPEED) != Z_OK)
        return -1;
    store_be32(frame, frame_header + (uint32_t)compressed);
    frame[4] = frame_version;
    store_be32(frame + 5, (uint32_t)length);
    return send_exact(channel, frame, 4 + frame_header + compressed, 0);
}

static int app_writes_pipe(size_t fd)
{
    return fd != 0 && fd != app_peer_response_fd;
}

static void app_with_pipes(int app, int pipes[6][2])
{
    /* Make copies before remapping, even if the kernel didn't open a console. */
    int executable = fcntl(app, F_DUPFD_CLOEXEC, app_peer_response_fd + 1);
    int fds[6];
    for (int i = 0; i < 6; i++)
        fds[i] = fcntl(pipes[i][app_writes_pipe((size_t)i)], F_DUPFD_CLOEXEC,
                       app_peer_response_fd + 1);
    for (int i = 0; i < 6; i++)
        if (fds[i] < 0 || dup2(fds[i], i) < 0)
            _exit(125);
    if (executable < 0 || signal(SIGPIPE, SIG_DFL) == SIG_ERR)
        _exit(125);
    exec_app(executable);
}

static void close_poll_fd(struct pollfd *fd)
{
    if (fd->fd >= 0)
        close(fd->fd);
    fd->fd = -1;
}

static int read_effect_response(int channel, size_t *payload)
{
    size_t count;
    if (read_envelope(channel, effect_response, &count) != 1 ||
        memcmp(effect_response + 1, output + 1, envelope_header - 1) != 0)
        return -1;
    *payload = count - envelope_header;
    return effect_response[0];
}

static int write_effect_response(int response, size_t payload)
{
    unsigned char length_bytes[4];
    store_be32(length_bytes, (uint32_t)payload);
    return write_exact(response, effect_response, 1) == 0 &&
           write_exact(response, length_bytes, sizeof(length_bytes)) == 0 &&
           write_exact(response, effect_response + envelope_header, payload) == 0 ? 0 : -1;
}

/* One peer proposal per active invocation; only the relay supplies source identity. */
static int forward_peer(int channel, int request, int response, unsigned char kind)
{
    unsigned char length_bytes[4];
    unsigned char *body = output + envelope_header;
    if ((kind != app_call && kind != app_cast) ||
        read_exact(request, length_bytes, sizeof(length_bytes)) != 0)
        return -1;
    uint32_t length = load_be32(length_bytes);
    if (length < peer_address_bytes || length > peer_address_bytes + max_peer_body ||
        read_exact(request, body, length) != 0 ||
        report(channel, kind == app_call ? peer_call : peer_cast, length) != 0)
        return -1;
    size_t payload;
    int tag = read_effect_response(channel, &payload);
    if ((tag == peer_reply && kind != app_call) ||
        (tag == peer_status && (payload != 1 || effect_response[envelope_header] > 5 ||
                                (effect_response[envelope_header] == 0 && kind != app_cast))) ||
        (tag != peer_reply && tag != peer_status))
        return -1;
    return write_effect_response(response, payload);
}

static int forward_domain(int channel, int request, int response)
{
    unsigned char length_bytes[4];
    unsigned char *body = output + envelope_header;
    if (read_exact(request, length_bytes, sizeof(length_bytes)) != 0)
        return -1;
    uint32_t length = load_be32(length_bytes);
    /* Route (1), schema length (2), then opaque schema and body. */
    if (length <= 3 || length > 3 + max_domain_data || read_exact(request, body, length) != 0)
        return -1;
    unsigned int schema = ((unsigned int)body[1] << 8) | body[2];
    if (schema == 0 || schema > max_domain_schema || schema > length - 3 ||
        report(channel, app_domain_event, length) != 0)
        return -1;
    size_t payload;
    if (read_effect_response(channel, &payload) != app_domain_result ||
        payload != 1 || effect_response[envelope_header] > 2)
        return -1;
    return write_effect_response(response, payload);
}

static int forward_task_ref(int channel, int response)
{
    size_t payload;
    if (report(channel, app_task_ref_request, 0) != 0 ||
        read_effect_response(channel, &payload) != app_task_ref || payload != task_ref_len)
        return -1;
    return write_effect_response(response, payload);
}

/* One model turn per invocation: forward the app's request, then relay the
   host's ordered response pieces until its end status. */
static int forward_model(int channel, int request, int response)
{
    unsigned char length_bytes[4];
    unsigned char *body = output + envelope_header;
    if (read_exact(request, length_bytes, sizeof(length_bytes)) != 0)
        return -1;
    uint32_t length = load_be32(length_bytes);
    if (length == 0 || length > max_app_body || read_exact(request, body, length) != 0 ||
        report(channel, app_model_request, length) != 0)
        return -1;
    for (;;) {
        size_t payload;
        int tag = read_effect_response(channel, &payload);
        if (tag == app_model_data ? payload == 0 || payload > max_output
                                  : tag != app_model_end || payload != 1 ||
                                    effect_response[envelope_header] > 2)
            return -1;
        if (write_effect_response(response, payload) != 0)
            return -1;
        if (tag == app_model_end)
            return 0;
    }
}

/* Relay one invocation. Poll all pipes so input and live output cannot deadlock. */
static int relay(int channel, struct pollfd fds[6], int response, size_t length)
{
    uint64_t sequences[2] = { 0, 0 };
    unsigned char result[4 + max_app_body];
    size_t result_len = 0;
    int ack = 0, bad_reply = 0, proposed = 0, queried = 0, domain_events = 0, modelled = 0;
    unsigned char *body = output + envelope_header;
    size_t sent = envelope_header - 1;

    /* The app sees submission kind, body, and EOF, not the correlation header.
     * A plain program sees the body alone, and may use its effect pipes at once. */
    if (input[0] == app_run) {
        sent = envelope_header;
        ack = 1;
        fds[5].events = POLLIN;
        if (sent == length)
            close_poll_fd(&fds[0]);
    } else {
        input[sent] = input[0];
    }
    while (fds[0].fd >= 0 || fds[1].fd >= 0 || fds[2].fd >= 0 || fds[3].fd >= 0) {
        int active = poll(fds, 6, -1);
        if (active < 0 && errno == EINTR)
            continue;
        if (active < 0 || fds[4].revents)
            return -1;
        for (int i = 0; i < 4; i++) {
            if (!fds[i].revents)
                continue;
            if (i == 0) {
                size_t count = length - sent;
                /* Linux POLLOUT guarantees room for a PIPE_BUF-sized write. */
                ssize_t n = write(fds[i].fd, input + sent,
                                  count < max_output ? count : max_output);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n < 0 && errno != EPIPE)
                    return -1;
                if (n < 0 || (sent += (size_t)n) == length)
                    close_poll_fd(&fds[i]);
                continue;
            }
            ssize_t n = read(fds[i].fd, body + 8, max_output);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                return -1;
            if (n == 0) {
                close_poll_fd(&fds[i]);
                if (i != app_reply_fd && report(channel, stdout_end + i - 1, 0) != 0)
                    return -1;
                continue;
            }
            if (i == app_reply_fd) {
                const unsigned char *bytes = body + 8;
                if (bad_reply)
                    continue;
                if (!ack) {
                    if (*bytes++ != app_ack) {
                        bad_reply = 1;
                        continue;
                    }
                    ack = 1;
                    fds[5].events = POLLIN;
                    n--;
                    if (report(channel, acknowledged, 0) != 0)
                        return -1;
                }
                if (input[0] == app_cast)
                    continue;
                if ((size_t)n > sizeof(result) - result_len)
                    bad_reply = 1;
                else {
                    memcpy(result + result_len, bytes, (size_t)n);
                    result_len += (size_t)n;
                }
                continue;
            }
            uint64_t sequence = sequences[i - 1]++;
            if (sequences[i - 1] == 0)
                return -1;
            store_be32(body, (uint32_t)(sequence >> 32));
            store_be32(body + 4, (uint32_t)sequence);
            if (report(channel, stdout_data + i - 1, (size_t)n + 8) != 0)
                return -1;
        }
        if (fds[5].revents && (ack || fds[3].fd < 0)) {
            unsigned char kind;
            ssize_t got = read(fds[5].fd, &kind, 1);
            if (got < 0 && errno == EINTR)
                continue;
            if (got == 0) {
                close_poll_fd(&fds[5]);
            } else if (got < 0 || !ack) {
                return -1;
            } else if (kind == app_task_ref_request) {
                if (queried || forward_task_ref(channel, response) != 0)
                    return -1;
                queried = 1;
            } else if (kind == app_model_request) {
                if (modelled || forward_model(channel, fds[5].fd, response) != 0)
                    return -1;
                modelled = 1;
            } else if (kind == app_domain_event) {
                if (domain_events >= max_domain_events ||
                    forward_domain(channel, fds[5].fd, response) != 0)
                    return -1;
                domain_events++;
            } else {
                if (proposed || forward_peer(channel, fds[5].fd, response, kind) != 0)
                    return -1;
                proposed = 1;
            }
        }
    }
    if (input[0] == app_call && !bad_reply && result_len >= 4 &&
        load_be32(result) == result_len - 4) {
        memcpy(body, result + 4, result_len - 4);
        return report(channel, reply, result_len - 4);
    }
    return 0;
}

static int run_submission(int channel, int app, size_t length)
{
    struct pollfd fds[6] = {
        { -1, POLLOUT, 0 }, { -1, POLLIN, 0 }, { -1, POLLIN, 0 }, { -1, POLLIN, 0 },
        { channel, POLLRDHUP, 0 },
        { -1, 0, 0 },
    };
    int pipes[6][2];
    size_t opened = 0;
    while (opened < 6 && pipe2(pipes[opened], O_CLOEXEC) == 0)
        opened++;
    /* A plain program's fd 3 has no reader, from before it starts, so one
     * written for calls fails rather than quietly losing its reply. */
    if (opened == 6 && input[0] == app_run) {
        close(pipes[app_reply_fd][0]);
        pipes[app_reply_fd][0] = -1;
    }
    pid_t child = opened == 6 ? fork() : -1;
    if (child == 0)
        app_with_pipes(app, pipes);
    for (size_t i = 0; i < opened; i++) {
        int writes = app_writes_pipe(i);
        close(pipes[i][writes]);
        if (i < 4)
            fds[i].fd = pipes[i][!writes];
    }
    if (opened > app_peer_request_fd)
        fds[5].fd = pipes[app_peer_request_fd][0];
    int result = child < 0 ? -1 : relay(channel, fds, pipes[app_peer_response_fd][1], length);
    for (size_t i = 0; i < 4; i++)
        close_poll_fd(&fds[i]);
    close_poll_fd(&fds[5]);
    if (opened > app_peer_response_fd)
        close(pipes[app_peer_response_fd][1]);
    if (child < 0)
        return -1;
    if (result < 0)
        kill(child, SIGKILL);
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (result < 0 || waited != child || (!WIFEXITED(status) && !WIFSIGNALED(status)))
        return -1;
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    store_be32(output + envelope_header, (uint32_t)code);
    return report(channel, exited, 4);
}

enum { control_port = 4051, waiting_port = 4052 };

static int listener(unsigned int port);
static int accept_host(int fd);

/* In the relay of a guest the host connects to, its line to PID 1. */
static int keeper = -1;
/* Whether the host connects to this guest (Firecracker) or is dialed (HVF). */
static int host_connects;

/* The host is about to save this guest. Firecracker drops every connection as it
 * does, so a guest it connects to listens again before saying so; HVF keeps the
 * stream, so a guest that dialed carries on with it. The host then says whether this guest carried on or is
 * a copy. A copy gets new random state and the time before it does anything else,
 * which only PID 1 may set. Returns the new channel, or -1. */
static int hold(int channel)
{
    unsigned char word[8], seed[48 + 8];
    const unsigned char holding = 'H';
    if (keeper < 0 || send_exact(keeper, &holding, 1, 0) != 0 || read_exact(keeper, word, 1) != 0)
        return -1;
    int data = -1;
    if ((host_connects && (data = listener(host_port)) < 0) ||
        send_exact(channel, (const unsigned char *)"TMHELD01", 8, 0) != 0)
        return -1;
    if (host_connects) {
        close(channel);
        channel = accept_host(data);
    }
    if (channel < 0 || read_exact(channel, word, sizeof(word)) != 0)
        return -1;
    const int copy = memcmp(word, "TMSEED01", sizeof(word)) == 0;
    if (!copy && memcmp(word, "TMBACK01", sizeof(word)) != 0)
        return -1;
    const unsigned char kind = copy ? 'S' : 'B';
    if (copy && read_exact(channel, seed, sizeof(seed)) != 0)
        return -1;
    if (send_exact(keeper, &kind, 1, 0) != 0 ||
        (copy && send_exact(keeper, seed, sizeof(seed), 0) != 0))
        return -1;
    explicit_bzero(seed, sizeof(seed));
    if (read_exact(keeper, word, sizeof(word)) != 0 ||
        send_exact(channel, word, sizeof(word), 0) != 0)
        return -1;
    return channel;
}

static int run_mailbox(int channel, int app)
{
    /* An image program's sandbox needs root to build. The program itself is in
       other namespaces and gives up its privileges there, so the relay keeps its own. */
    int image = is_image_launch(app);
    /* The app inherits these credentials. It must not be able to inspect the
       same-UID relay or reopen its host socket via /proc or ptrace. */
    /* Running PID 1 never reopens /init. Keep its TinyMachines implementation
       and protocol strings away from the application. The relay test harness
       has no /init; a real guest must fail closed on other errors. */
    uid_t user = 65534;
    if (image) {
        /* The record's user, which every launch of it checks again. */
        unsigned char id[4];
        if (pread(app, id, sizeof(id), 8) != (ssize_t)sizeof(id))
            return -1;
        user = (uid_t)id[0] << 24 | (uid_t)id[1] << 16 | (uid_t)id[2] << 8 | id[3];
    }
    /* A volume's files belong to whoever the program runs as. */
    if ((chmod("/init", 0000) != 0 && errno != ENOENT) ||
        for_each_volume(give_to, user) != 0 ||
        (!image && drop_guest_privileges() != 0) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return -1;
    uid_t uid, euid, suid;
    gid_t gid, egid, sgid;
    /* Read back kernel state before readiness, in the relay itself. */
    if ((!image && (getresuid(&uid, &euid, &suid) != 0 ||
                    getresgid(&gid, &egid, &sgid) != 0 ||
                    uid != 65534 || euid != 65534 || suid != 65534 ||
                    gid != 65534 || egid != 65534 || sgid != 65534 ||
                    getgroups(0, NULL) != 0 ||
                    prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)) ||
        prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        signal(SIGPIPE, SIG_IGN) == SIG_ERR || await_host(channel, 0xad) != 0)
        return -1;
    for (;;) {
        size_t length;
        int next = read_submission(channel, &length);
        if (next <= 0)
            return next;
        if (next == 2) {
            channel = hold(channel);
            if (channel < 0)
                return -1;
            continue;
        }
        if (image && input[0] != app_run)
            return -1; /* it has no descriptors to acknowledge or reply on */
        if (report(channel, delivered, 0) != 0 || run_submission(channel, app, length) != 0)
            return -1;
    }
}


static int wait_for_success(pid_t child)
{
    if (child < 0)
        return -1;
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}


/* A kernel with no console device starts PID 1 with stdin, stdout and stderr
 * closed. Open /dev/null there so an app has all three and nothing else it
 * opens lands on those numbers. */
static int keep_stdio(void)
{
    int fd = 0;
    while (fd <= 2 && fcntl(fd, F_GETFD) >= 0)
        ++fd;
    if (fd > 2)
        return 0;
    if ((mkdir("/dev", 0755) != 0 && errno != EEXIST) ||
        (mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)) != 0 && errno != EEXIST) ||
        chmod("/dev/null", 0666) != 0)
        return -1;
    do {
        fd = open("/dev/null", O_RDWR);
    } while (fd >= 0 && fd < 2);
    if (fd > 2)
        close(fd);
    return fd < 0 ? -1 : 0;
}

/* Programs talk to each other over loopback only: bring up `lo`. The machine
 * has no network device, so nothing else can be reached. */
static int loopback_up(void)
{
    struct ifreq request = { .ifr_name = "lo" };
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int result = fd < 0 || ioctl(fd, SIOCGIFFLAGS, &request) != 0 ? -1 : 0;
    if (result == 0) {
        request.ifr_flags |= IFF_UP;
        result = ioctl(fd, SIOCSIFFLAGS, &request);
    }
    if (fd >= 0)
        close(fd);
    return result;
}

static int mount_processes(void)
{
    /* Software resolves paths through /proc/self/fd, so it needs procfs. Keep
       global CPU, boot, device-tree and interrupt metadata out of that view. */
    return (mkdir("/proc", 0555) == 0 || errno == EEXIST) &&
           mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                 "hidepid=2,subset=pid") == 0 ? 0 : -1;
}

/* The host puts `TM_SOFTWARE=a,b` on the kernel command line from the signed
 * packs and has checked the names: lowercase letters, digits, `-` and `_`.
 * Each disk is mounted at /software/NAME.
 *
 * With `TM_VERITY` the host has not checked the blocks: the command line also
 * had the kernel build, for disk i, a linear device 2i and over it the
 * dm-verity device 2i+1. Only the latter is ever mounted. */
/* Every machine has a /tmp, held in memory and gone at stop, and loopback. */
static int prepare_machine(void)
{
    return (mkdir("/tmp", 0700) == 0 || errno == EEXIST) && chmod("/tmp", 01777) == 0 &&
           loopback_up() == 0 ? 0 : -1;
}

static int mount_software(void)
{
    const char *names = getenv("TM_SOFTWARE");
    if (names == NULL)
        return 0;
    int verity = getenv("TM_VERITY") != NULL;
    if ((mkdir("/dev", 0755) != 0 && errno != EEXIST) ||
        mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, NULL) != 0 ||
        mkdir("/software", 0755) != 0)
        return -1;
    for (int index = 0; *names != '\0'; index++) {
        size_t length = strcspn(names, ",");
        char disk[sizeof("/dev/dm-") + 11], at[sizeof("/software/") + 64];
        int device = verity ? snprintf(disk, sizeof(disk), "/dev/dm-%d", 2 * index + 1)
                            : snprintf(disk, sizeof(disk), "/dev/vd%c", 'a' + index);
        int size = snprintf(at, sizeof(at), "/software/%.*s", (int)length, names);
        int readonly = 0;
        int fd = open(disk, O_RDONLY | O_CLOEXEC);
        if (device < 0 || size < 0 || (size_t)size >= sizeof(at) || mkdir(at, 0755) != 0 ||
            fd < 0 || ioctl(fd, BLKROGET, &readonly) != 0 || readonly != 1 || close(fd) != 0 ||
            mount(disk, at, "ext4", MS_RDONLY | MS_NOSUID | MS_NODEV, "noload") != 0 ||
            unlink(disk) != 0)
            return -1;
        if (verity) {
            char linear[sizeof("/dev/dm-") + 11];
            int size = snprintf(linear, sizeof(linear), "/dev/dm-%d", 2 * index);
            if (size < 0 || (size_t)size >= sizeof(linear) || unlink(linear) != 0 ||
                (unlink("/dev/vda") != 0 && errno != ENOENT))
                return -1;
        }
        names += length + (names[length] == ',');
    }
    return mount_processes();
}

/* One PID 1 for both host transports. A host that connects to the guest
 * (Firecracker) says so on the kernel command line; otherwise the guest dials
 * out (HVF). On Firecracker a reset alone cannot distinguish success from a
 * panic; only PID 1 holds the separate shutdown stream. */

/* Opened last and never answered: once the host can reach it, the others are
   open and this guest is only waiting. The host may then save it. */
static int listener(unsigned int port)
{
    const struct sockaddr_vm address = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY, .svm_port = port,
    };
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
                    listen(fd, 1) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The next connection, if it is the host's. */
static int accept_peer(int fd)
{
    struct sockaddr_vm peer = {0};
    socklen_t length;
    int stream;
    do {
        length = sizeof(peer);
        stream = accept4(fd, (struct sockaddr *)&peer, &length, SOCK_CLOEXEC);
    } while (stream < 0 && errno == EINTR);
    if (stream >= 0 && (length != sizeof(peer) || peer.svm_family != AF_VSOCK ||
                        peer.svm_cid != VMADDR_CID_HOST)) {
        close(stream);
        return -1;
    }
    return stream;
}

/* Consume the listener, even if the single peer fails authentication. */
static int accept_host(int fd)
{
    int stream = accept_peer(fd);
    close(fd);
    return stream;
}

static void child_ended(int signal)
{
    (void)signal;
}

/* Stop every process but PID 1 and the relay, or continue them. A save takes
 * place in between, so one the app left running draws nothing in a copy before
 * the copy has new random state. One the app had stopped itself is continued too.
 * Only in a guest: anywhere else -1 is every process of the machine. */
static void others(pid_t relay, int signal)
{
    if (getpid() != 1)
        return;
    kill(-1, signal);
    if (signal == SIGSTOP)
        kill(relay, SIGCONT);
}

/* Serve the relay until it ends. Before a save it says so, and the app's
 * processes stop; after one a copy needs its random state and time set here. A
 * guest the host connects to also listens on its control port again, where the
 * host connects anew. */
static void keep(pid_t relay, int line, int *finish)
{
    /* Without SA_RESTART, so that an ending child interrupts the read. */
    const struct sigaction woken = { .sa_handler = child_ended };
    if (sigaction(SIGCHLD, &woken, NULL) != 0)
        return;
    int control = -1, held = 0;
    for (;;) {
        /* Reap the app's orphans, but leave the relay for the one who judges it. */
        siginfo_t ended = {0};
        while (waitid(P_ALL, 0, &ended, WEXITED | WNOHANG | WNOWAIT) == 0 && ended.si_pid != 0 &&
               ended.si_pid != relay) {
            waitpid(ended.si_pid, NULL, 0);
            ended.si_pid = 0;
        }
        unsigned char kind;
        ssize_t n = read(line, &kind, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n != 1)
            break;
        if (kind == 'H' && !held) {
            held = 1;
            others(relay, SIGSTOP);
            if ((host_connects && (control = listener(control_port)) < 0) ||
                send_exact(line, &kind, 1, 0) != 0)
                break;
            continue;
        }
        if ((kind != 'S' && kind != 'B') || !held)
            break;
        held = 0;
        if (host_connects) {
            int again = accept_host(control);
            control = -1;
            if (again < 0)
                break;
            close(*finish);
            *finish = again;
        }
        if (kind == 'S' ? reseed(line) != 0
                        : send_exact(line, (const unsigned char *)"TMBACKOK", 8, 0) != 0)
            break;
        others(relay, SIGCONT);
    }
    if (control >= 0)
        close(control);
}

/* Fork the relay, which takes the app and serves `channel`, and keep it. */
static int run_relay(int *finish, int channel)
{
    int line[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, line) != 0)
        return -1;
    pid_t relay = fork();
    if (relay == 0) {
        close(*finish);
        close(line[0]);
        keeper = line[1];
        int app = receive_app(channel);
        _exit(app >= 0 && run_mailbox(channel, app) == 0 ? 0 : 125);
    }
    close(channel);
    close(line[1]);
    if (relay > 0)
        keep(relay, line[0], finish);
    close(line[0]);
    int result = wait_for_success(relay);
    return release_volumes() == 0 ? result : -1;
}

static void confirm_finish(int finish)
{
    unsigned char byte = 0xae;
    if (send_exact(finish, &byte, 1, 0) == 0) {
        /* Don't reset before the host has consumed the marker and closed. */
        ssize_t n;
        do {
            n = read(finish, &byte, 1);
        } while (n > 0 || (n < 0 && errno == EINTR));
    }
}

static void boot(void)
{
    int data = listener(host_port);
    if (data < 0)
        return;
    int control = listener(control_port);
    int waiting = control < 0 ? -1 : listener(waiting_port);
    int finish = waiting < 0 ? -1 : accept_host(control);
    close(waiting);
    if (finish < 0) {
        close(data);
        return;
    }
    int channel = accept_host(data);
    if (channel >= 0 && run_relay(&finish, channel) == 0)
        confirm_finish(finish);
    close(finish);
}

int main(void)
{
    /* The kernel hands PID 1 unknown NAME=value boot arguments as environment. */
    host_connects = getenv("TM_HOST_CONNECTS") != NULL;
    if (host_connects) {
        if (keep_stdio() == 0 && prepare_machine() == 0 && mount_software() == 0)
            boot();
        reboot(RB_AUTOBOOT);
        return 125;
    }
    if (keep_stdio() != 0 || prepare_machine() != 0 || mount_software() != 0) {
        reboot(RB_AUTOBOOT);
        return 125;
    }
    /* There is no second stream to close here: the reset says how it ended. */
    int channel = host_channel(), none = -1;
    int result = channel < 0 ? -1 : run_relay(&none, channel);
    if (result != 0) {
        reboot(RB_AUTOBOOT);
        return 125;
    }
    reboot(RB_POWER_OFF);
    return 126;
}
