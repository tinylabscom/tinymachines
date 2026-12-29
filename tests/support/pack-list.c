/* Development-only entrypoint using the existing mailbox application ABI. */
#include <dirent.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    unsigned char kind, extra;
    if (read(0, &kind, 1) != 1 || kind != 1 || read(0, &extra, 1) != 0)
        return 2;
    if (write(3, "\1", 1) != 1)
        return 3;
    DIR *dir = opendir("/opt/tinymachine");
    if (!dir)
        return 4;
    int found = 0;
    for (struct dirent *entry; (entry = readdir(dir));) {
        if (strcmp(entry->d_name, "pack-witness.txt") == 0)
            found |= 1;
        if (strcmp(entry->d_name, "pack-second.txt") == 0)
            found |= 2;
    }
    closedir(dir);
    static const char reply[] = "pack-witness.txt\npack-second.txt\n";
    static const char out[] = "pack listing complete\n";
    static const char err[] = "pack listing diagnostic\n";
    unsigned char length[4] = {0, 0, 0, sizeof(reply) - 1};
    if (found != 3 || write(1, out, sizeof(out) - 1) != sizeof(out) - 1 ||
        write(2, err, sizeof(err) - 1) != sizeof(err) - 1 ||
        write(3, length, sizeof(length)) != sizeof(length) ||
        write(3, reply, sizeof(reply) - 1) != sizeof(reply) - 1)
        return 5;
    return 0;
}
