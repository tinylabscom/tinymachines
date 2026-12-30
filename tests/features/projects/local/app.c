/* A program that expects what any Linux machine gives it: a /tmp it can write
 * and a 127.0.0.1 it can reach. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>

int main(void)
{
    char read[4] = "";
    FILE *file = fopen("/tmp/kept", "w+");
    if (file == NULL || fputs("tmp", file) == EOF || fseek(file, 0, SEEK_SET) != 0 ||
        fgets(read, sizeof(read), file) == NULL)
        return perror("/tmp"), 1;
    struct sockaddr_in at = { .sin_family = AF_INET,
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t size = sizeof(at);
    int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(server, (struct sockaddr *)&at, size) != 0 || listen(server, 1) != 0 ||
        getsockname(server, (struct sockaddr *)&at, &size) != 0 ||
        connect(client, (struct sockaddr *)&at, size) != 0)
        return perror("127.0.0.1"), 1;
    printf("%s and loopback work\n", read);
    return 0;
}
