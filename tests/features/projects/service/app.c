/* A program written for calls: it replies "hello" to one, whatever the input. The mailbox pipes:
 * fd 0 is a kind byte (1 = Call) then the input, fd 3 takes an acknowledgement
 * byte and, for a Call, a big-endian length and the reply. */
#include <unistd.h>

static char input[1 + 65495];

int main(void)
{
    size_t size = 0;
    ssize_t n;
    while ((n = read(0, input + size, sizeof(input) - size)) > 0)
        size += (size_t)n;
    if (n < 0 || size == 0 || write(3, "\1", 1) != 1)
        return 1;

    static const char reply[] = "hello\n";
    static const char header[4] = { 0, 0, 0, sizeof(reply) - 1 };
    if (input[0] == 1 && (write(3, header, 4) != 4 || write(3, reply, sizeof(reply) - 1) != sizeof(reply) - 1))
        return 1;
    return 0;
}
