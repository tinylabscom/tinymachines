/* The typed program, with its pack's file on a software disk: it replies "hello"
 * to a call only if the disk is mounted. fd 0 is a kind byte (1 = Call) then the
 * input, fd 3 takes an acknowledgement byte and, for a Call, a big-endian
 * length and the reply. */
#include <string.h>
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
    if (input[0] != 1)
        return 0;
    /* The disk's file must be in the guest. */
    if (access("/software/typed/marker", F_OK) != 0)
        return 1;

    const char *reply = "hello\n";
    const char header[4] = { 0, 0, 0, (char)strlen(reply) };
    return write(3, header, 4) == 4 && write(3, reply, strlen(reply)) == (ssize_t)strlen(reply) ? 0 : 1;
}
