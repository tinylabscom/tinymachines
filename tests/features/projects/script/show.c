/* An interpreter that prints the script it is given. */
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char text[4096];
    int script = argc == 2 ? open(argv[1], O_RDONLY) : -1;
    ssize_t size = read(script, text, sizeof(text));
    return size > 0 && write(1, text, (size_t)size) == size ? 0 : 1;
}
