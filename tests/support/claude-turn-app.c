/* Test-only signed entrypoint for the live Claude Code model turn. The app
 * runs the unmodified binary against a loopback-only HTTP endpoint and carries
 * its one Messages request to the host over the mailbox effect pipe. It holds
 * no credential and has no network device: the host owns the key and origin. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../tools/boot-bundle/mailbox-app.h"

#ifdef __x86_64__
#define CLAUDE_LOADER "/software/claude/lib/ld-linux-x86-64.so.2"
#else
#define CLAUDE_LOADER "/software/claude/lib/ld-linux-aarch64.so.1"
#endif

enum { max_request = max_app_body, effect_in = app_peer_response_fd, effect_out = app_peer_request_fd };

static unsigned char request[max_request];
static unsigned char piece[4096];

static int read_full(int fd, unsigned char *dst, size_t count)
{
    while (count) {
        ssize_t n = read(fd, dst, count);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        dst += n;
        count -= (size_t)n;
    }
    return 0;
}

static int write_full(int fd, const unsigned char *src, size_t count)
{
    while (count) {
        ssize_t n = write(fd, src, count);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        src += n;
        count -= (size_t)n;
    }
    return 0;
}

/* Read one HTTP request: headers, then exactly Content-Length body bytes.
 * The buffer is static and zeroed, so it is always NUL-terminated. */
static ssize_t read_http(int fd)
{
    size_t have = 0, head = 0;
    long length = 0;
    while (have < sizeof(request) - 1) {
        if (!head) {
            const char *end = strstr((const char *)request, "\r\n\r\n");
            if (end) {
                head = (size_t)(end - (const char *)request) + 4;
                const char *field = strcasestr((const char *)request, "\r\ncontent-length:");
                if (!field || (size_t)(field - (const char *)request) >= head)
                    return -1;
                length = strtol(field + 17, NULL, 10);
                if (length < 0 || (size_t)length > sizeof(request) - 1 - head)
                    return -1;
            }
        }
        if (head && have >= head + (size_t)length)
            return (ssize_t)(head + (size_t)length);
        ssize_t n = read(fd, request + have, sizeof(request) - 1 - have);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        have += (size_t)n;
    }
    return -1;
}

/* Carry the request to the host and stream its response to the client. */
static int serve_model(int client, size_t length)
{
    unsigned char header[5] = { app_model_request };
    store_be32(header + 1, (uint32_t)length);
    if (write_full(effect_out, header, sizeof(header)) != 0 ||
        write_full(effect_out, request, length) != 0)
        return -1;
    static const char head[] =
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
    int started = 0;
    for (;;) {
        unsigned char meta[5];
        if (read_full(effect_in, meta, sizeof(meta)) != 0)
            return -1;
        size_t count = load_be32(meta + 1);
        if (count > sizeof(piece) || read_full(effect_in, piece, count) != 0)
            return -1;
        if (meta[0] == app_model_end) {
            if (count != 1 || piece[0] != 0) {
                static const char bad[] =
                    "HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
                if (!started)
                    write_full(client, (const unsigned char *)bad, sizeof(bad) - 1);
                return -1;
            }
            return 0;
        }
        if (meta[0] != app_model_data)
            return -1;
        if (!started && write_full(client, (const unsigned char *)head, sizeof(head) - 1) != 0)
            return -1;
        started = 1;
        if (write_full(client, piece, count) != 0)
            return -1;
    }
}

int main(void)
{
    static unsigned char prompt[max_app_body];
    size_t length = 0;
    ssize_t n;
    while ((n = read(STDIN_FILENO, prompt + length, sizeof(prompt) - 1 - length)) > 0)
        length += (size_t)n;
    if (n < 0 || length == 0 || prompt[0] == '-')
        return 5;
    prompt[length] = 0;

    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t size = sizeof(address);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(listener, 1) != 0 || getsockname(listener, (struct sockaddr *)&address, &size) != 0)
        return 6;
    char url[64];
    snprintf(url, sizeof(url), "ANTHROPIC_BASE_URL=http://127.0.0.1:%u", ntohs(address.sin_port));

    int output[2];
    if (pipe2(output, O_CLOEXEC) != 0)
        return 2;
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (child == 0) {
        if (dup2(output[1], STDOUT_FILENO) < 0)
            _exit(125);
        char *const args[] = {
            CLAUDE_LOADER, "--library-path",
            "/software/claude/lib",
            "/software/claude/claude", "--bare", "--print", "--tools", "", "--strict-mcp-config",
            "--disable-slash-commands", "--no-session-persistence", "--model",
            "claude-sonnet-4-6", (char *)prompt, NULL,
        };
        char *const env[] = {
            "HOME=/tmp", "PATH=/usr/bin:/bin", url,
            "ANTHROPIC_API_KEY=tm-development-placeholder-not-a-credential",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "CLAUDE_CODE_MAX_OUTPUT_TOKENS=256",
            "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING=1", "MAX_THINKING_TOKENS=0", NULL,
        };
        if (chdir("/tmp") != 0)
            _exit(124);
        execve(args[0], args, env);
        _exit(126);
    }
    close(output[1]);

    /* The first request is the turn. Any other is refused: one turn per invocation. */
    static unsigned char text[max_app_body];
    size_t text_len = 0;
    int served = 0, turn_ok = 1;
    struct pollfd fds[2] = { { listener, POLLIN, 0 }, { output[0], POLLIN, 0 } };
    while (fds[1].fd >= 0) {
        if (poll(fds, 2, -1) < 0 && errno != EINTR)
            return 3;
        if (fds[0].revents & POLLIN) {
            int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
            if (client >= 0) {
                ssize_t got = served ? -1 : read_http(client);
                if (got > 0) {
                    served = 1;
                    turn_ok = serve_model(client, (size_t)got) == 0;
                } else {
                    static const char busy[] =
                        "HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
                    write_full(client, (const unsigned char *)busy, sizeof(busy) - 1);
                }
                close(client);
            }
        }
        if (fds[1].revents & (POLLIN | POLLHUP)) {
            n = read(output[0], text + text_len, sizeof(text) - text_len);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                fds[1].fd = -1;
            else
                text_len += (size_t)n;
        }
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        !served || !turn_ok || text_len == 0)
        return 4;
    if (write_full(STDOUT_FILENO, text, text_len) != 0)
        return 6;
    return 0;
}
