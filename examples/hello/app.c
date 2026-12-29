/* An ordinary program: `tinymachine machine run` gives it the input as stdin, and its
 * stdout, stderr and exit status become the command's. Nothing here knows it
 * runs in a VM. */
#include <unistd.h>

int main(void)
{
    static const char out[] = "hello\n";
    return write(1, out, sizeof(out) - 1) != sizeof(out) - 1;
}
