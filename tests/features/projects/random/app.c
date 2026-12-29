/* Prints fresh random bytes, so a scenario can check that two runs from one
 * saved VM do not get the same ones, and on stderr the time, so it can check
 * that a restored VM's clock is current. An app cannot write files here. */
#include <stdio.h>
#include <sys/random.h>
#include <time.h>

int main(void)
{
    unsigned char bytes[16];
    if (getrandom(bytes, sizeof(bytes), 0) != sizeof(bytes))
        return 1;
    for (unsigned i = 0; i < sizeof(bytes); i++)
        printf("%02x", bytes[i]);
    fprintf(stderr, "%lld", (long long)time(NULL));
    return fflush(stdout) != 0;
}
