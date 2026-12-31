/* Says how much memory the machine got, and echoes its input. */
#include <stdio.h>
#include <sys/sysinfo.h>
#include <unistd.h>

int main(void)
{
    struct sysinfo info;
    char bytes[64];
    if (sysinfo(&info) != 0 || read(0, bytes, sizeof(bytes)) < 0)
        return 1;
    unsigned long long total = (unsigned long long)info.totalram * info.mem_unit;
    puts(total > 600ULL << 20 ? "more than 600 MiB" : "at most 512 MiB");
    return 0;
}
