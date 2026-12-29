/* Bounded source and artifact wire operations shared by guest toolchains. */
#include <linux/if_alg.h>
#include <stdint.h>
#include <stdlib.h>

#define JOB_SIZE (30 + 3 * DIGEST_SIZE)
#define BYTE_LIMIT (4U * 1024U * 1024U)

static unsigned char *read_bounded_file(const char *path, size_t limit, size_t *size)
{
    struct stat meta;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    unsigned char *bytes = NULL;
    if (fstat(fd, &meta) == 0 && S_ISREG(meta.st_mode) && meta.st_size > 0 &&
        (uintmax_t)meta.st_size <= limit) {
        *size = (size_t)meta.st_size;
        bytes = malloc(*size);
        if (bytes != NULL && !read_exact(fd, bytes, *size)) {
            free(bytes);
            bytes = NULL;
        }
    }
    close(fd);
    return bytes;
}

static bool send_exact(int fd, const void *buffer, size_t size)
{
    const unsigned char *bytes = buffer;
    while (size != 0) {
        ssize_t n = send(fd, bytes, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes += n;
        size -= (size_t)n;
    }
    return true;
}

static bool hash_bytes(const void *first, size_t first_len, const void *last,
                       size_t last_len, unsigned char digest[DIGEST_SIZE])
{
    struct sockaddr_alg address = {.salg_family = AF_ALG, .salg_type = "hash", .salg_name = "sha384"};
    int listener = socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0)
        return false;
    int fd = bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0 ?
             accept4(listener, NULL, NULL, SOCK_CLOEXEC) : -1;
    close(listener);
    if (fd < 0)
        return false;
    bool ok = (first_len == 0 || send(fd, first, first_len, MSG_MORE) == (ssize_t)first_len) &&
              send(fd, last, last_len, 0) == (ssize_t)last_len && read_exact(fd, digest, DIGEST_SIZE);
    close(fd);
    return ok;
}

static uint32_t load_be32(const unsigned char *bytes)
{
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 |
           (uint32_t)bytes[2] << 8 | bytes[3];
}

static bool copy_source(const char *path, const unsigned char *source, size_t bytes)
{
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0444);
    if (fd < 0)
        return false;
    while (bytes != 0) {
        ssize_t written = write(fd, source, bytes);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0) {
            close(fd);
            return false;
        }
        source += written;
        bytes -= (size_t)written;
    }
    return close(fd) == 0;
}

static bool return_artifact_bytes(int channel, const char *artifact, const unsigned char *job)
{
    size_t size;
    unsigned char *bytes = read_bounded_file(artifact, BYTE_LIMIT, &size);
    unsigned char header[28 + DIGEST_SIZE] = {'T','M','B','R','E','S','0','1'};
    if (bytes == NULL)
        return false;
    memcpy(header + 8, job + 10, 16);
    for (size_t i = 0; i < 4; ++i)
        header[24 + i] = (unsigned char)(size >> (24 - 8 * i));
    bool ok = hash_bytes(NULL, 0, bytes, size, header + 28) &&
              send_exact(channel, header, sizeof(header)) && send_exact(channel, bytes, size);
    free(bytes);
    unsigned char ack;
    return ok && shutdown(channel, SHUT_WR) == 0 && read_exact(channel, &ack, 1) && ack == 0xac;
}

/* `outputs` are the output flags this toolchain accepts; a job sets at most one. */
static unsigned char *accept_job(int channel, unsigned char job[JOB_SIZE], unsigned char kind, unsigned char outputs, const char *lock_path, size_t *size)
{
    unsigned char envelope[12 + DIGEST_SIZE], digest[DIGEST_SIZE];
    if (!read_exact(channel, envelope, sizeof(envelope)) || memcmp(envelope, "TMBLDJ02", 8) != 0 ||
        !read_exact(channel, job, JOB_SIZE) || memcmp(job, "TMBJOB01", 8) != 0 ||
        (job[8] & ~outputs) != kind || (job[8] & 0xc0) == 0xc0 || job[9] != 1)
        return NULL;
    uint32_t bytes = load_be32(job + 26);
    if (bytes == 0 || bytes > BYTE_LIMIT || load_be32(envelope + 8) != JOB_SIZE + bytes)
        return NULL;
    unsigned char *source = malloc(bytes);
    if (source == NULL)
        return NULL;
    size_t lock_size;
    unsigned char *lock = read_bounded_file(lock_path, BYTE_LIMIT, &lock_size);
    bool bound = lock != NULL && read_exact(channel, source, bytes) &&
        hash_bytes(NULL, 0, source, bytes, digest) && memcmp(job + 30, digest, DIGEST_SIZE) == 0 &&
        hash_bytes(NULL, 0, lock, lock_size, digest) && memcmp(job + 30 + DIGEST_SIZE, digest, DIGEST_SIZE) == 0 &&
        hash_bytes(job, JOB_SIZE, source, bytes, digest) && memcmp(envelope + 12, digest, DIGEST_SIZE) == 0;
    free(lock);
    if (!bound) {
        free(source);
        return NULL;
    }
    *size = bytes;
    return source;
}
