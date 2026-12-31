/* An interpreter that prints the script it is given. Given anything else, as a
 * pack's application, it prints its arguments and the value of K; for the
 * argument `memory`, also how much the machine got. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int script = argc == 2 ? open(argv[1], O_RDONLY) : -1;
    if (script >= 0) {
        char text[4096];
        ssize_t size = read(script, text, sizeof(text));
        return size > 0 && write(1, text, (size_t)size) == size ? 0 : 1;
    }
    for (int i = 1; i < argc; i++)
        puts(argv[i]);
    struct sysinfo info;
    if (argc == 2 && strcmp(argv[1], "memory") == 0 && sysinfo(&info) == 0)
        puts((unsigned long long)info.totalram * info.mem_unit > 600ULL << 20
                 ? "more than 600 MiB" : "at most 512 MiB");
    const char *k = getenv("K");
    if (k != NULL)
        printf("K=%s\n", k);
    return fflush(stdout) == 0 ? 0 : 1;
}
