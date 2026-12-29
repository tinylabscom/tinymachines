/* Writes as many bytes to stdout as stdin asks for, as lines of text. */
#include <stdio.h>
#include <string.h>

int main(void)
{
    long left = 0;
    char block[4096];
    if (scanf("%ld", &left) != 1)
        return 2;
    memset(block, 'a', sizeof block);
    block[sizeof block - 1] = '\n';
    while (left > 0) {
        size_t size = left < (long)sizeof block ? (size_t)left : sizeof block;
        if (fwrite(block, 1, size, stdout) != size)
            return 1;
        left -= (long)size;
    }
    return fflush(stdout) != 0;
}
