/* Linux as Android shows it to a program: no file takes a second name, and nothing tells when a file
   was made. For LD_PRELOAD, with the library's tests (elsewhere.sh). */
#define _GNU_SOURCE
#include <errno.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int statx(int folder, const char *restrict path, int flags, unsigned mask, struct statx *restrict seen) {
    long result = syscall(SYS_statx, folder, path, flags, mask, seen);
    if (result == 0) {
        seen->stx_mask &= ~STATX_BTIME;
        seen->stx_btime.tv_sec = 0;
        seen->stx_btime.tv_nsec = 0;
    }
    return (int)result;
}

int linkat(int from, const char *path, int to, const char *name, int flags) {
    (void)from; (void)path; (void)to; (void)name; (void)flags;
    errno = EACCES;
    return -1;
}

int link(const char *path, const char *name) {
    (void)path; (void)name;
    errno = EACCES;
    return -1;
}
