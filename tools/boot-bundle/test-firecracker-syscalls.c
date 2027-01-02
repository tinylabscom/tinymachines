/* Substitute Linux abstract Unix sockets for vsock; bind/listen/accept and
   descriptor lifetimes still run against the kernel. Leave AF_ALG alone. */
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <linux/random.h>
#include <linux/vm_sockets.h>
#include <sys/sysmacros.h>
#include <time.h>

static int listeners[2] = {-1, -1};
int __real_socket(int, int, int);
int __wrap_socket(int family, int type, int protocol)
{
    if (family != AF_VSOCK)
        return __real_socket(family, type, protocol);
    assert(type == (SOCK_STREAM | SOCK_CLOEXEC));
    return __real_socket(AF_UNIX, type, protocol);
}

int __real_bind(int, const struct sockaddr *, socklen_t);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (addr->sa_family != AF_VSOCK)
        return __real_bind(fd, addr, len);
    const struct sockaddr_vm *vm = (const struct sockaddr_vm *)addr;
    assert(len == sizeof(*vm) && vm->svm_cid == VMADDR_CID_ANY);
    assert(vm->svm_port >= 4050 && vm->svm_port <= 4052);
    if (vm->svm_port < 4052) /* 4052 only says the guest is waiting */
        listeners[vm->svm_port - 4050] = fd;
    static pid_t guest; /* PID 1's, also for what the relay binds */
    if (guest == 0)
        guest = getpid();
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    int n = snprintf(un.sun_path + 1, sizeof(un.sun_path) - 1,
                     "tm-init-%d-%u", guest, vm->svm_port);
    return __real_bind(fd, (struct sockaddr *)&un, offsetof(struct sockaddr_un, sun_path) + 1 + n);
}

int __real_accept4(int, struct sockaddr *, socklen_t *, int);
int __wrap_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags)
{
    if (!addr) /* AF_ALG */
        return __real_accept4(fd, addr, len, flags);
    static int calls;
    int index = fd == listeners[0] ? 0 : 1;
    assert(listeners[index] == fd && flags == SOCK_CLOEXEC);
    if (calls++ < 2) { /* at boot: control first, with data already listening */
        int listening;
        socklen_t size = sizeof(listening);
        assert(index == 2 - calls);
        assert(getsockopt(listeners[0], SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) == 0 &&
               listening);
    }
    struct sockaddr_vm peer = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST};
    if (getenv("TEST_BAD_PORT") && atoi(getenv("TEST_BAD_PORT")) == 4050 + index)
        peer.svm_cid = 42;
    assert(*len == sizeof(peer));
    *(struct sockaddr_vm *)addr = peer;
    return __real_accept4(fd, NULL, NULL, flags);
}

/* PID 1 opens up /tmp and brings up loopback before it listens. Only root may
   do either, so stand in for both and check what was asked for. */
int __real_chmod(const char *, mode_t);
int __wrap_chmod(const char *path, mode_t mode)
{
    if (strcmp(path, "/tmp") != 0)
        return __real_chmod(path, mode);
    assert(mode == 01777);
    return 0;
}

int __real_ioctl(int, unsigned long, ...);
int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list arguments;
    va_start(arguments, request);
    void *argument = va_arg(arguments, void *);
    va_end(arguments);
    /* A reseeded guest would otherwise change this machine's random state. */
    if (request == RNDADDENTROPY || request == RNDRESEEDCRNG)
        return 0;
    if (request != SIOCSIFFLAGS)
        return __real_ioctl(fd, request, argument);
    const struct ifreq *link = argument;
    assert(strcmp(link->ifr_name, "lo") == 0 && (link->ifr_flags & IFF_UP));
    return 0;
}

/* The device a reseed makes, as a plain file its unlink removes, and no new time. */
int __wrap_mknod(const char *path, mode_t mode, dev_t device)
{
    assert(strcmp(path, "/tm-random") == 0 && S_ISCHR(mode) && device == makedev(1, 8));
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    return fd < 0 ? -1 : close(fd);
}

int __wrap_clock_settime(clockid_t clock, const struct timespec *time)
{
    assert(clock == CLOCK_REALTIME && time->tv_sec == 0 && time->tv_nsec == 1);
    return 0;
}

int __wrap_reboot(int cmd)
{
    _exit(cmd == (int)RB_AUTOBOOT ? 0 : 100);
}

/* Test the supervisor's clean-exit handshake without a privileged Linux
   guest. The full suite separately obtains that exit from the actual relay. */
pid_t __real_fork(void);
pid_t __wrap_fork(void)
{
    pid_t child = __real_fork();
    if (child == 0 && getenv("TEST_CLEAN_RELAY") != NULL)
        _exit(0);
    return child;
}
