/* Test-only signed entrypoint. A readiness acknowledgement witnesses the
 * real binary returning its exact output, not just a successful exec. It runs
 * Claude Code unless the including build names another program. */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define CLAUDE_LOADER "/software/claude/lib/ld-linux-x86-64.so.2"
#else
#define CLAUDE_LOADER "/software/claude/lib/ld-linux-aarch64.so.1"
#endif

#ifndef TM_EXPECTED
#define TM_EXPECTED "2.1.358 (Claude Code)\n"
#define TM_ARGS CLAUDE_LOADER, "--library-path", \
    "/software/claude/lib", "/software/claude/claude", "--version"
#define TM_ENV "HOME=/tmp", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
#endif

int main(void)
{
    const char expected[] = TM_EXPECTED;
    char result[sizeof(expected)];
    int output[2];
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        pipe(output) != 0)
        return 1;
#ifndef TM_NO_INPUT
    unsigned char input[3];
    size_t received = 0;
    while (received < sizeof(input)) {
        ssize_t count = read(STDIN_FILENO, input + received, sizeof(input) - received);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0)
            return 5;
        if (count == 0)
            break;
        received += (size_t)count;
    }
    if (received != 1 || input[0] != 'v')
        return 5;
#endif
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (child == 0) {
        close(output[0]);
        if (dup2(output[1], STDOUT_FILENO) < 0)
            _exit(125);
        close(output[1]);
        char *const args[] = { TM_ARGS, NULL };
        char *const env[] = { TM_ENV, NULL };
        execve(args[0], args, env);
        _exit(126);
    }
    close(output[1]);
    size_t size = 0;
    while (size < sizeof(result)) {
        ssize_t count = read(output[0], result + size, sizeof(result) - size);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0)
            return 3;
        if (count == 0)
            break;
        size += (size_t)count;
    }
    close(output[0]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        size != sizeof(expected) - 1 || memcmp(result, expected, size) != 0)
        return 4;
    if (write(STDOUT_FILENO, result, size) != (ssize_t)size)
        return 6;
    return 0;
}
