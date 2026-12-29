/* Checks one text artifact given on stdin and prints a JSON verdict. */
#include <stdio.h>
#include <unistd.h>

static char text[65495];

int main(void)
{
    size_t length = 0;
    ssize_t n;
    while ((n = read(0, text + length, sizeof(text) - length)) > 0)
        length += (size_t)n;
    if (n < 0)
        return 1;

    const char *reason = NULL;
    unsigned line = 1;
    for (size_t i = 0; i < length && !reason; i++) {
        if (text[i] == '\r')
            reason = "carriage return";
        else if (text[i] == '\n' && i > 0 && (text[i - 1] == ' ' || text[i - 1] == '\t'))
            reason = "trailing whitespace";
        else if (text[i] == '\n')
            line++;
    }
    if (!reason && (length == 0 || text[length - 1] != '\n'))
        reason = length ? "no final newline" : "empty artifact";

    if (reason)
        printf("{\"accepted\":false,\"line\":%u,\"reason\":\"%s\"}\n", line, reason);
    else
        printf("{\"accepted\":true,\"lines\":%u,\"bytes\":%zu}\n", line - 1, length);
    return fflush(stdout) != 0;
}
