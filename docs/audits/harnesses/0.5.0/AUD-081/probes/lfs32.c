/* The symbols the crate binds on 32-bit glibc (`libc::openat`) and the one the standard library
   binds (`open64`): a new file, written across 2 GiB. The file is sparse. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    int fds[2] = { openat(AT_FDCWD, "sparse-openat", flags, 0600), open64("sparse-open64", flags, 0600) };
    const char *names[2] = { "openat", "open64" };
    for (int i = 0; i < 2; i++) {
        long long at = lseek64(fds[i], (1LL << 31) - 1, SEEK_SET);
        errno = 0;
        ssize_t wrote = write(fds[i], "public", 6);
        printf("%s: long %zu bits, at %lld, write %zd (%s)\n", names[i], 8 * sizeof(long), at, wrote, strerror(errno));
    }
    unlink("sparse-openat");
    unlink("sparse-open64");
    return 0;
}
