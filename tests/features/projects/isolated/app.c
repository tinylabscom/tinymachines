/* Reports the guest's network interfaces, what a direct external connection
 * does, whether a new vsock is allowed and whether Unix sockets work. Exits 0
 * only if the machine has just `lo`, no route out, no new vsock and Unix
 * sockets. */
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

int main(void)
{
    struct if_nameindex *names = if_nameindex();
    if (!names)
        return 1;
    int others = 0;
    printf("interfaces:");
    for (struct if_nameindex *i = names; i->if_index; i++)
    {
        printf(" %s", i->if_name);
        others += strcmp(i->if_name, "lo") != 0;
    }
    if_freenameindex(names);

    /* A documentation address (RFC 5737). Non-blocking: a route would answer
     * "in progress" rather than hang. */
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(80) };
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0 || inet_pton(AF_INET, "192.0.2.1", &to.sin_addr) != 1)
        return 1;
    int failed = connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0 ? errno : 0;
    /* C libraries word the error differently, so test the code itself. */
    printf("\nexternal connection: %s\n",
           failed == ENETUNREACH ? "no route" : failed ? strerror(failed) : "connected");
    /* Only the init and its relay talk to the host over vsock. */
    int refused = socket(AF_VSOCK, SOCK_STREAM, 0) < 0 && errno == EAFNOSUPPORT;
    /* Ordinary programs use these internally, so the guest kernel has them. */
    int pair[2];
    int local = socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0;
    printf("vsock: %s\nunix socket pair: %s\n", refused ? "refused" : "allowed",
           local ? "yes" : "no");
    return fflush(stdout) != 0 || others != 0 || failed != ENETUNREACH || !refused || !local;
}
