/* Signed development app for the mailbox variant, never installed in the guest filesystem. */
#define _GNU_SOURCE
#include <poll.h>
#include <dirent.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "mailbox-app.h"

enum {
    list_root = 1, follow_log = 2, follow_for_attach = 3, invalid_output = 4,
    split_secret = 5, flood_output = 6, route_peer_call = 7, route_peer_cast = 8,
    route_peer_secret = 9,
    timing_stream = 10, domain_events = 11, keep_note = 12,
};

/* Disposable witness value; never an operator credential. */
static const char fixture_secret[] =
    "73af001b73af001b73af001b73af001b"
    "73af001b73af001b73af001b73af001b";

static ssize_t read_once(int fd, void *buffer, size_t size)
{
    ssize_t n;
    do {
        n = read(fd, buffer, size);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int write_all(int fd, const void *buffer, size_t size)
{
    const char *bytes = buffer;
    while (size != 0) {
        ssize_t n = write(fd, bytes, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        bytes += n;
        size -= (size_t)n;
    }
    return 0;
}

static int read_all(int fd, unsigned char *buffer, size_t size)
{
    while (size != 0) {
        ssize_t n = read_once(fd, buffer, size);
        if (n <= 0)
            return -1;
        buffer += n;
        size -= (size_t)n;
    }
    return 0;
}

static int peer_exchange(unsigned char kind, unsigned char input, const unsigned char target[peer_address_bytes],
                         char *result, size_t capacity)
{
    unsigned char request[5] = { kind };
    unsigned char response[5];
    store_be32(request + 1, peer_address_bytes + 1);
    if (write_all(app_peer_request_fd, request, sizeof(request)) != 0 ||
        write_all(app_peer_request_fd, target, peer_address_bytes) != 0 ||
        write_all(app_peer_request_fd, &input, 1) != 0 ||
        read_all(app_peer_response_fd, response, sizeof(response)) != 0)
        return -1;
    uint32_t length = load_be32(response + 1);
    if (response[0] == 13 && kind == app_call && length <= capacity)
        return read_all(app_peer_response_fd, (unsigned char *)result, length) == 0
                ? (int)length : -1;
    const char *statuses[] = {
        "peer cast durably accepted\n", "peer route denied\n", "peer epoch stale\n",
        "peer queue full\n", "peer failed\n", "peer outcome unknown\n",
    };
    unsigned char status;
    if (response[0] != 14 || length != 1 ||
        read_all(app_peer_response_fd, &status, 1) != 0 ||
        status >= sizeof(statuses) / sizeof(statuses[0]) ||
        (status == 0 && kind != app_cast))
        return -1;
    length = (uint32_t)strlen(statuses[status]);
    if (length > capacity)
        return -1;
    memcpy(result, statuses[status], length);
    return (int)length;
}

static int domain_event(unsigned char route, const char *schema, const char *body, size_t body_len)
{
    size_t schema_len = strlen(schema);
    unsigned char request[8] = { app_domain_event };
    unsigned char response[6];
    store_be32(request + 1, (uint32_t)(3 + schema_len + body_len));
    request[5] = route;
    request[6] = (unsigned char)(schema_len >> 8);
    request[7] = (unsigned char)schema_len;
    if (write_all(app_peer_request_fd, request, sizeof(request)) != 0 ||
        write_all(app_peer_request_fd, schema, schema_len) != 0 ||
        write_all(app_peer_request_fd, body, body_len) != 0 ||
        read_all(app_peer_response_fd, response, sizeof(response) - 1) != 0 ||
        response[0] != app_domain_result || load_be32(response + 1) != 1 ||
        read_all(app_peer_response_fd, response + 5, 1) != 0 || response[5] > 2)
        return -1;
    return response[5];
}

static int read_task_ref(unsigned char task[task_ref_len])
{
    unsigned char query = app_task_ref_request;
    unsigned char response[5];
    if (write_all(app_peer_request_fd, &query, 1) != 0 ||
        read_all(app_peer_response_fd, response, sizeof(response)) != 0 ||
        response[0] != app_task_ref || load_be32(response + 1) != task_ref_len ||
        read_all(app_peer_response_fd, task, task_ref_len) != 0)
        return -1;
    for (size_t i = 0; i < task_ref_len; i++)
        if (!((task[i] >= '0' && task[i] <= '9') || (task[i] >= 'a' && task[i] <= 'f')))
            return -1;
    return 0;
}

static int domain_witness(char *result)
{
    unsigned char task[task_ref_len];
    if (read_task_ref(task) != 0)
        return -1;

    /* Synthetic /event/inference-start from the MedLog 0.1 OpenAPI model. */
    static const char medlog[] =
        "{\"event_id\":\"551b1676-1837-4278-988d-59ba3166b83e\","
        "\"timestamp\":\"2026-01-10T05:31:19Z\",\"medlog_version\":\"0.1\","
        "\"system_metadata\":{\"app_name\":\"tm-synthetic-witness\"},"
        "\"model_instance\":{\"model_id\":\"synthetic-model\"},"
        "\"user_identity\":{\"caller_type\":\"service\",\"caller_id\":\"synthetic-fixture\"},"
        "\"target_identity\":{\"target_type\":\"none\"},"
        "\"inputs\":{\"prompt\":\"Synthetic inference only\"}}";
    static const char opaque[] = "opaque-unregistered-witness\0\xff";
    static const char denied[] = "opaque-denied-witness";
    int medlog_status = domain_event(1, "medlog.inference-start", medlog, sizeof(medlog) - 1);
    if (medlog_status < 0)
        return -1;
    int opaque_status = domain_event(1, "example.unregistered", opaque, sizeof(opaque) - 1);
    if (opaque_status < 0)
        return -1;
    int denied_status = domain_event(2, "example.denied", denied, sizeof(denied) - 1);
    if (denied_status < 0)
        return -1;

    memcpy(result, task, sizeof(task));
    /* Reply with the task ref and pipe statuses, not the domain data. */
    char statuses[] = { '\n', '0' + medlog_status, ' ', '0' + opaque_status,
                        ' ', '0' + denied_status, '\n' };
    memcpy(result + sizeof(task), statuses, sizeof(statuses));
    return sizeof(task) + sizeof(statuses);
}

static int write_timing_stream(unsigned char long_run)
{
#if defined(__aarch64__)
    static const char hex[] = "0123456789abcdef";
    char record[17];
    record[16] = '\n';
    int samples = long_run ? 1000 : 6;
    for (int i = 0; i < samples; i++) {
        uint64_t ticks;
        /* Use the virtual counter, not Linux CLOCK_MONOTONIC's boot epoch. */
        __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(ticks) :: "memory");
        for (int column = 15; column >= 0; column--) {
            record[column] = hex[ticks & 15];
            ticks >>= 4;
        }
        if (write_all(STDOUT_FILENO, record, sizeof(record)) != 0)
            return -1;
        struct timespec delay = { .tv_nsec = 1000000 };
        while (nanosleep(&delay, &delay) != 0)
            if (errno != EINTR)
                return -1;
    }
    return 0;
#else
    (void)long_run;
    return -1;
#endif
}

static int listing(char *result, size_t size)
{
    DIR *dir = opendir("/");
    if (dir == NULL)
        return -1;
    size_t used = sizeof("listing /\n") - 1;
    memcpy(result, "listing /\n", used);
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (entry == NULL) {
            if (errno != 0)
                break;
            closedir(dir);
            return (int)used;
        }
        struct stat stat;
        if (fstatat(dirfd(dir), entry->d_name, &stat, AT_SYMLINK_NOFOLLOW) != 0)
            break;
        char type = S_ISDIR(stat.st_mode) ? 'd' : S_ISLNK(stat.st_mode) ? 'l' : '-';
        int n = snprintf(result + used, size - used, "%c%04o %lu %u %u %lld %s\n", type,
                         (unsigned)(stat.st_mode & 07777), (unsigned long)stat.st_nlink,
                         (unsigned)stat.st_uid, (unsigned)stat.st_gid,
                         (long long)stat.st_size, entry->d_name);
        if (n < 0 || (size_t)n >= size - used)
            break;
        used += (size_t)n;
    }
    closedir(dir);
    return -1;
}

static int follow(int long_view)
{
    const char *const lines[] = { "fixture-log: first\n", "fixture-log: second\n",
                                  "fixture-log: third\n" };
    const char notice[] = "follow: watching fixture.log\n";
    int log = memfd_create("fixture.log", MFD_CLOEXEC);
    if (log < 0)
        return -1;
    if (write_all(STDERR_FILENO, notice, sizeof(notice) - 1) != 0)
        goto error;
    off_t end = 0;
    size_t count = sizeof(lines) / sizeof(lines[0]);
    size_t ticks = long_view ? 12 : count;
    for (size_t i = 0; i < ticks; i++) {
        const char *line = i < count ? lines[i] : "fixture-log: live\n";
        size_t size = strlen(line);
        if (pwrite(log, line, size, end) != (ssize_t)size)
            goto error;
        end += (off_t)size;
        char buffer[128];
        ssize_t n = read_once(log, buffer, sizeof(buffer));
        if (n != (ssize_t)size || write_all(STDOUT_FILENO, buffer, (size_t)n) != 0)
            goto error;
        struct timespec delay = { .tv_nsec = 250000000 };
        while (nanosleep(&delay, &delay) != 0) {
            if (errno != EINTR)
                goto error;
        }
    }
    close(log);
    return 0;
error:
    close(log);
    return -1;
}

/* Witnesses of what two copies of one machine share. */
static void continued(int signal)
{
    (void)signal;
    unsigned char random[16];
    int woken = open("/tmp/woken", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (woken >= 0 && getrandom(random, sizeof(random), 0) == sizeof(random))
        for (size_t i = 0; i < sizeof(random); ++i)
            dprintf(woken, "%02x", random[i]);
    close(woken);
}

/* A process left running, which notes random bytes whenever it is continued. */
static int stay(void)
{
    const struct sigaction action = { .sa_handler = continued };
    if (sigaction(SIGCONT, &action, NULL) != 0)
        return -1;
    pid_t child = fork();
    if (child != 0)
        return child < 0 ? -1 : 0;
    /* It must not hold the pipes the run is waiting to see end. */
    for (int fd = 0; fd < 1024; ++fd)
        close(fd);
    for (;;)
        pause();
}

/* Keeps the byte in /tmp/notes, and prints some random bytes, everything kept and
 * what a process left behind has noted. Given "s", leaves that process. */
static int note(char given)
{
    char kept[4096];
    unsigned char random[16];
    int notes = open("/tmp/notes", O_RDWR | O_CREAT | O_APPEND, 0600);
    ssize_t n;
    if (notes < 0 || write(notes, &given, 1) != 1 || (n = pread(notes, kept, sizeof(kept), 0)) <= 0 ||
        getrandom(random, sizeof(random), 0) != sizeof(random))
        return -1;
    for (size_t i = 0; i < sizeof(random); ++i)
        printf("%02x", random[i]);
    printf(" %.*s|", (int)n, kept);
    if (given == 's' && stay() != 0)
        return -1;
    int woken = open("/tmp/woken", O_RDONLY);
    if (woken >= 0 && (n = read(woken, kept, sizeof(kept))) > 0)
        printf("%.*s", (int)n, kept);
    return fflush(stdout);
}

int main(void)
{
    uid_t uid, euid, suid;
    gid_t gid, egid, sgid;
    if (getresuid(&uid, &euid, &suid) != 0 ||
        getresgid(&gid, &egid, &sgid) != 0 ||
        uid != 65534 || euid != 65534 || suid != 65534 ||
        gid != 65534 || egid != 65534 || sgid != 65534 ||
        getgroups(0, NULL) != 0 ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 125;

    unsigned char kind, opcode, extra, timing_mode = 0, given = 0, ack = app_ack;
    unsigned char target[peer_address_bytes];
    /* Run as a plain program, fd 3 has no reader and stdin is the body alone. */
    struct pollfd replies = { app_reply_fd, POLLOUT, 0 };
    int plain = poll(&replies, 1, 0) == 1 && (replies.revents & POLLERR) != 0;
    kind = app_run;
    /* A plain run with no input only checks what the app may do. */
    ssize_t first = plain ? read_once(STDIN_FILENO, &opcode, 1) : -1;
    if (first == 0)
        return 0;
    if ((!plain && (read_once(STDIN_FILENO, &kind, 1) != 1 ||
                    (kind != app_call && kind != app_cast))) ||
        (plain ? first != 1 : read_once(STDIN_FILENO, &opcode, 1) != 1) ||
        (opcode < list_root || opcode > keep_note) ||
        (opcode == keep_note && read_once(STDIN_FILENO, &given, 1) != 1) ||
        (opcode >= route_peer_call && opcode <= route_peer_secret &&
         read_all(STDIN_FILENO, target, sizeof(target)) != 0) ||
        (opcode == timing_stream &&
         (read_once(STDIN_FILENO, &timing_mode, 1) != 1 || timing_mode > 1)) ||
        read_once(STDIN_FILENO, &extra, 1) != 0)
        return 2;
    if (!plain && write_all(app_reply_fd, &ack, 1) != 0)
        return 1;

    char result[4096];
    int length;
    if (opcode == list_root) {
        length = listing(result, sizeof(result));
        if (length < 0 || write_all(STDOUT_FILENO, result, (size_t)length) != 0)
            return 1;
    } else if (opcode == split_secret) {
        static const char label[] = "credential=";
        unsigned char task[task_ref_len];
        /* The relay forwards stdout before serving the task query. Wait for
           a broker round trip rather than assuming a sleep splits output. */
        if (write_all(STDOUT_FILENO, label, sizeof(label) - 1) != 0 ||
            write_all(STDOUT_FILENO, fixture_secret, 32) != 0 ||
            read_task_ref(task) != 0 ||
            write_all(STDOUT_FILENO, fixture_secret + 32, 32) != 0 ||
            write_all(STDOUT_FILENO, "\n", 1) != 0)
            return 1;
        length = sizeof(fixture_secret) - 1;
        memcpy(result, fixture_secret, (size_t)length);
    } else if (opcode == timing_stream) {
        if (write_timing_stream(timing_mode) != 0)
            return 1;
        length = 0;
    } else if (opcode == keep_note) {
        if (note((char)given) != 0)
            return 1;
        length = 0;
    } else if (opcode == domain_events) {
        length = domain_witness(result);
        if (length < 0)
            return 1;
    } else if (opcode >= route_peer_call && opcode <= route_peer_secret) {
        unsigned char peer_input = opcode == route_peer_cast ? follow_for_attach :
                                  opcode == route_peer_secret ? split_secret : list_root;
        length = peer_exchange(opcode == route_peer_cast ? app_cast : app_call,
                               peer_input, target, result, sizeof(result));
        if (length < 0)
            return 1;
    } else if (opcode == flood_output) {
        memset(result, 'x', sizeof(result));
        for (int i = 0; i < 256; i++)
            if (write_all(STDOUT_FILENO, result, sizeof(result)) != 0)
                return 1;
        length = 0;
    } else {
        if (opcode == invalid_output) {
            const unsigned char unsupported[] = { 0xff, '\n' };
            const char notice[] = "fixture: safe stderr\n";
            // Leave time for the observer to attach before the invalid frame.
            struct timespec delay = { .tv_sec = 1 };
            if (nanosleep(&delay, NULL) != 0 ||
                write_all(STDOUT_FILENO, unsupported, sizeof(unsupported)) != 0 ||
                write_all(STDERR_FILENO, notice, sizeof(notice) - 1) != 0)
                return 1;
        } else if (follow(opcode == follow_for_attach) != 0) {
            return 1;
        }
        const char done[] = "follow complete\n";
        length = sizeof(done) - 1;
        memcpy(result, done, (size_t)length);
    }
    if (kind == app_call) {
        unsigned char size[4];
        store_be32(size, (uint32_t)length);
        if (write_all(app_reply_fd, size, sizeof(size)) != 0 ||
            write_all(app_reply_fd, result, (size_t)length) != 0)
            return 1;
    }
    return 0;
}
