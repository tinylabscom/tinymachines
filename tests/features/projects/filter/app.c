/* An ordinary filter that knows nothing about the VM it runs in: stdin to
 * stdout until end of input, a count on stderr, and status 3 for input that
 * starts with `x`. */
#include <stdio.h>

int main(void)
{
    size_t count = 0;
    int first = EOF;
    for (int byte; (byte = getchar()) != EOF; count++) {
        if (count == 0)
            first = byte;
        putchar(byte);
    }
    fprintf(stderr, "filtered %zu bytes\n", count);
    return fflush(stdout) != 0 || ferror(stdin) ? 1 : first == 'x' ? 3 : 0;
}
