/* Preloaded into every_call: counts the file calls of the library, between the marks that the program
 * sets, and has those that SPC_FAIL numbers, from 1 on, fail with EIO. Each that failed is written
 * at once to the file SPC_LOG, and all of them at the end to SPC_CALLS, as "phase call". A flush
 * that does not fail does nothing, as the runs are thousands. With SPC_FAT every volume says that
 * it is FAT, and knows no second names. With SPC_UNDATED none tells when a file was made. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BEGINS "/spc-begin-"
#define ENDS "/spc-end"

static int fails[4], n_fails, count, fat, undated;
static char phase[16], calls[1 << 16];
static size_t written;

__attribute__((constructor)) static void begin(void) {
    const char *asked = getenv("SPC_FAIL");
    while (asked && *asked && n_fails < 4) {
        fails[n_fails++] = atoi(asked);
        asked = strchr(asked, ',');
        if (asked) asked++;
    }
    fat = getenv("SPC_FAT") != NULL;
    undated = getenv("SPC_UNDATED") != NULL;
}

/* Adds the text to the file that the variable names. */
static void add(const char *variable, const char *text, size_t length) {
    const char *path = getenv(variable);
    if (!path) return;
    int file = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (file < 0 || syscall(SYS_write, file, text, length) != (long)length) abort();
    syscall(SYS_close, file);
}

__attribute__((destructor)) static void end(void) { add("SPC_CALLS", calls, written); }

/* Whether the path is a mark, which begins or ends a phase and leads nowhere. */
static int marks(const char *path) {
    if (!path) return 0;
    if (!strncmp(path, BEGINS, sizeof BEGINS - 1)) {
        snprintf(phase, sizeof phase, "%s", path + sizeof BEGINS - 1);
    } else if (!strcmp(path, ENDS)) {
        phase[0] = 0;
    } else {
        return 0;
    }
    errno = ENOENT;
    return 1;
}

static int fail(const char *name) {
    if (!phase[0]) return 0;
    char line[64];
    int length = snprintf(line, sizeof line, "%s %s\n", phase, name);
    if (written + (size_t)length > sizeof calls) abort();
    memcpy(calls + written, line, (size_t)length);
    written += (size_t)length;
    count++;
    for (int i = 0; i < n_fails; i++)
        if (fails[i] == count) {
            add("SPC_LOG", line, (size_t)length);
            errno = EIO;
            return 1;
        }
    return 0;
}

#define HOOK(type, name, bad, parameters, arguments)                                              \
    type name parameters {                                                                       \
        static __typeof__(&name) real;                                                           \
        if (!real) real = (__typeof__(&name))dlsym(RTLD_NEXT, #name);                             \
        return fail(#name) ? bad : real arguments;                                               \
    }

/* Rust asks once without a path whether the system has this call. */
int statx(int d, const char *restrict p, int f, unsigned m, struct statx *restrict s) {
    static __typeof__(&statx) real;
    if (!real) real = (__typeof__(&statx))dlsym(RTLD_NEXT, "statx");
    if (marks(p) || (p && fail("statx"))) return -1;
    int answer = real(d, p, f, m, s);
    if (undated && !answer) s->stx_mask &= ~STATX_BTIME;
    return answer;
}
int lstat64(const char *restrict p, struct stat64 *restrict s) {
    static __typeof__(&lstat64) real;
    if (!real) real = (__typeof__(&lstat64))dlsym(RTLD_NEXT, "lstat64");
    return marks(p) || fail("lstat64") ? -1 : real(p, s);
}
HOOK(int, fstat64, -1, (int d, struct stat64 *s), (d, s))
HOOK(int, stat64, -1, (const char *restrict p, struct stat64 *restrict s), (p, s))
HOOK(int, fstatat64, -1, (int d, const char *restrict p, struct stat64 *restrict s, int f),
     (d, p, s, f))
HOOK(int, mkdir, -1, (const char *p, mode_t m), (p, m))
HOOK(int, mkdirat, -1, (int d, const char *p, mode_t m), (d, p, m))
HOOK(int, unlink, -1, (const char *p), (p))
HOOK(int, rmdir, -1, (const char *p), (p))
HOOK(int, unlinkat, -1, (int d, const char *p, int f), (d, p, f))
HOOK(int, rename, -1, (const char *a, const char *b), (a, b))
HOOK(int, renameat, -1, (int d, const char *a, int e, const char *b), (d, a, e, b))
HOOK(int, renameat2, -1, (int d, const char *a, int e, const char *b, unsigned f), (d, a, e, b, f))
HOOK(int, fchmod, -1, (int d, mode_t m), (d, m))
HOOK(int, chmod, -1, (const char *p, mode_t m), (p, m))
HOOK(int, fchmodat, -1, (int d, const char *p, mode_t m, int f), (d, p, m, f))
HOOK(char *, realpath, NULL, (const char *restrict p, char *restrict r), (p, r))
HOOK(char *, getcwd, NULL, (char *b, size_t s), (b, s))
HOOK(ssize_t, readlink, -1, (const char *restrict p, char *restrict b, size_t s), (p, b, s))
HOOK(ssize_t, write, -1, (int d, const void *b, size_t s), (d, b, s))
HOOK(off64_t, lseek64, -1, (int d, off64_t o, int w), (d, o, w))
HOOK(off_t, lseek, -1, (int d, off_t o, int w), (d, o, w))
HOOK(DIR *, fdopendir, NULL, (int d), (d))
HOOK(struct dirent64 *, readdir64, NULL, (DIR *d), (d))
HOOK(struct dirent *, readdir, NULL, (DIR *d), (d))

int fsync(int d) { (void)d; return fail("fsync") ? -1 : 0; }
int fdatasync(int d) { (void)d; return fail("fdatasync") ? -1 : 0; }

int fstatfs64(int d, struct statfs64 *s) {
    if (fail("fstatfs64")) return -1;
    int told = (int)syscall(SYS_fstatfs, d, s);
    if (told == 0 && fat) s->f_type = 0x4D44;
    return told;
}

/* A volume without second names. */
static int no_link(void) { errno = EPERM; return -1; }

int linkat(int d, const char *a, int e, const char *b, int f) {
    if (fail("linkat")) return -1;
    return fat ? no_link() : (int)syscall(SYS_linkat, d, a, e, b, f);
}
int link(const char *a, const char *b) {
    if (fail("link")) return -1;
    return fat ? no_link() : (int)syscall(SYS_linkat, AT_FDCWD, a, AT_FDCWD, b, 0);
}

#define MODE                                                                                     \
    mode_t mode = 0;                                                                             \
    if (flags & (O_CREAT | __O_TMPFILE)) {                                                       \
        va_list more;                                                                            \
        va_start(more, flags);                                                                   \
        mode = va_arg(more, mode_t);                                                             \
        va_end(more);                                                                            \
    }
#define OPEN(name)                                                                               \
    int name(const char *p, int flags, ...) {                                                    \
        MODE return fail(#name) ? -1 : (int)syscall(SYS_openat, AT_FDCWD, p, flags, mode);        \
    }
#define OPENAT(name)                                                                             \
    int name(int d, const char *p, int flags, ...) {                                             \
        MODE return fail(#name) ? -1 : (int)syscall(SYS_openat, d, p, flags, mode);               \
    }
OPEN(open)
OPEN(open64)
OPENAT(openat)
OPENAT(openat64)

/* A debug build asks of each descriptor whether it is open before it closes it, which is no call of
 * the library's. */
#define FCNTL(name)                                                                              \
    int name(int d, int command, ...) {                                                          \
        va_list more;                                                                            \
        va_start(more, command);                                                                 \
        long argument = va_arg(more, long);                                                      \
        va_end(more);                                                                            \
        if (command != F_GETFD && fail("fcntl")) return -1;                                       \
        return (int)syscall(SYS_fcntl, d, command, argument);                                    \
    }
FCNTL(fcntl)
FCNTL(fcntl64)

/* The library makes some calls by their number. */
long syscall(long number, ...) {
    static __typeof__(&syscall) real;
    if (!real) real = (__typeof__(&syscall))dlsym(RTLD_NEXT, "syscall");
    long a[6];
    va_list more;
    va_start(more, number);
    for (int i = 0; i < 6; i++) a[i] = va_arg(more, long);
    va_end(more);
    if (number == SYS_statx && fail("statx-by-number")) return -1;
    if (number == SYS_renameat2 && fail("renameat2-by-number")) return -1;
    return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
