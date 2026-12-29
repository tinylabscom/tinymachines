/* Test-only mailbox entrypoint, signed separately from the guest boot bundle. */
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <unistd.h>
#include "../../tools/boot-bundle/mailbox-app.h"

/* Shortened only by the local pipe-ABI check. */
#ifndef BUSY_SECONDS
#define BUSY_SECONDS 60
#endif

/* The relay services task-ref only after forwarding the ACK. Without this
 * round trip it could poll stdout before fd 3 and deliver the marker first. */
static int await_ack_forwarded(void)
{
    const unsigned char query = app_task_ref_request;
    unsigned char response[5 + task_ref_len];
    if (write(app_peer_request_fd, &query, 1) != 1)
        return 0;
    size_t used = 0;
    while (used < sizeof(response)) {
        ssize_t n = read(app_peer_response_fd, response + used, sizeof(response) - used);
        if (n <= 0)
            return 0;
        used += (size_t)n;
    }
    return response[0] == app_task_ref && load_be32(response + 1) == task_ref_len;
}

int main(void)
{
    unsigned char kind, extra;
    const unsigned char ack = app_ack;
    if (read(STDIN_FILENO, &kind, 1) != 1 || kind != app_call ||
        read(STDIN_FILENO, &extra, 1) != 0)
        return 2;
    if (write(app_reply_fd, &ack, 1) != 1 || !await_ack_forwarded())
        return 1;

    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        return 1;
    static const char marker[] = "busy: working\n";
    volatile uint32_t counter = 0;
    int announced = 0;
    do {
        for (unsigned i = 0; i < 65536; ++i)
            ++counter;
        if (!announced) {
            if (write(STDOUT_FILENO, marker, sizeof(marker) - 1) != sizeof(marker) - 1)
                return 1;
            announced = 1;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            return 1;
    } while (now.tv_sec - start.tv_sec < BUSY_SECONDS ||
             (now.tv_sec - start.tv_sec == BUSY_SECONDS && now.tv_nsec < start.tv_nsec));

    /* Failsafe if not stopped: an empty length-prefixed reply to the call. */
    const unsigned char empty_reply[4] = {0};
    return write(app_reply_fd, empty_reply, sizeof(empty_reply)) == sizeof(empty_reply) ? 0 : 1;
}
