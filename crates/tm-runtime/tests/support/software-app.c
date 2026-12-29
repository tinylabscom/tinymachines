/* Test app: check the concealed guest view and read both software disks.
 * Built with WATCH, instead succeed only once a read of the second disk is
 * refused, which happens after the host changes it under the running guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int filled(const char *path, unsigned char expected)
{
    static unsigned char bytes[4096];
    int fd = open(path, O_RDONLY);
    long total = 0;
    ssize_t n = fd < 0 ? -1 : 0;
    while (fd >= 0 && (n = read(fd, bytes, sizeof(bytes))) > 0) {
        for (ssize_t i = 0; i < n; i++)
            if (bytes[i] != expected)
                return 0;
        total += n;
    }
    return n == 0 && total == 700000;
}

#ifdef WATCH
int main(void)
{
    static _Alignas(4096) unsigned char block[4096];
    if (!filled("/software/first/data", 'a'))
        return 1;
    /* O_DIRECT: every read reaches the device, so none is served from cache.
     * No count or deadline: a stuck read ends with the test job. */
    int fd = open("/software/second/data", O_RDONLY | O_DIRECT);
    while (fd >= 0) {
        ssize_t n = pread(fd, block, sizeof(block), 0);
        if (n < 0)
            return errno == EIO ? 0 : 1;
        for (ssize_t i = 0; i < n; i++)
            if (block[i] != 'b')
                return 1; /* changed bytes reached the app */
    }
    return 1;
}
#else
static int absent(const char *path)
{
    errno = 0;
    return access(path, F_OK) != 0 && errno == ENOENT;
}

static int concealed(void)
{
    static const char *const global[] = {
        "/proc/cpuinfo", "/proc/cmdline", "/proc/version", "/proc/interrupts",
        "/proc/device-tree", "/dev/vda", "/dev/dm-0", "/dev/dm-1",
        "/dev/dm-2", "/dev/dm-3",
    };
    for (size_t i = 0; i < sizeof(global) / sizeof(global[0]); i++)
        if (!absent(global[i]))
            return 0;
    int init = open("/init", O_RDONLY);
    if (init >= 0) {
        close(init);
        return 0;
    }
    if (errno != EACCES)
        return 0;
    char executable[64];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length < 0)
        return 0;
    executable[length] = '\0';
    int input = open("/proc/self/fd/0", O_RDONLY);
    if (input < 0)
        return 0;
    close(input);
    return strcmp(executable, "/memfd:app (deleted)") == 0;
}

int main(void)
{
    return concealed() && filled("/software/first/data", 'a') &&
           filled("/software/second/data", 'b') ? 0 : 1;
}
#endif
