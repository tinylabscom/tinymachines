/* Keeps what it has been given in /tmp, and says it back with some random bytes,
 * so a test can tell what two copies of one machine share. Given "stay", it also
 * leaves a process behind that notes random bytes whenever it is continued. */
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <stdio.h>
#include <sys/random.h>
#include <unistd.h>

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

static int stay(void)
{
    const struct sigaction action = { .sa_handler = continued };
    if (sigaction(SIGCONT, &action, NULL) != 0)
        return -1;
    pid_t child = fork();
    if (child != 0)
        return child < 0 ? -1 : 0;
    /* It must not hold the pipes the call is waiting to see end. */
    for (int fd = 0; fd < 1024; ++fd)
        close(fd);
    for (;;)
        pause();
}

int main(void)
{
    char given[256], kept[4096];
    unsigned char random[16];
    ssize_t n = read(0, given, sizeof(given));
    int notes = open("/tmp/notes", O_RDWR | O_CREAT | O_APPEND, 0600);
    if (n <= 0 || notes < 0 || write(notes, given, (size_t)n) != n)
        return 1;
    n = pread(notes, kept, sizeof(kept), 0);
    if (n <= 0 || getrandom(random, sizeof(random), 0) != sizeof(random))
        return 1;
    for (size_t i = 0; i < sizeof(random); ++i)
        printf("%02x", random[i]);
    printf(" %.*s|", (int)n, kept);
    if (strncmp(given, "stay", 4) == 0 && stay() != 0)
        return 1;
    int woken = open("/tmp/woken", O_RDONLY);
    if (woken >= 0 && (n = read(woken, kept, sizeof(kept))) > 0)
        printf("%.*s", (int)n, kept);
    return 0;
}
