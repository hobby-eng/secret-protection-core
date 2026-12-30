/* LD_PRELOAD, for AUD-098-FUN007: two saves in FOLDER fail together, and the drive fails the one
 * flush of FOLDER that comes after both removed their private folders. As Linux has it (errseq),
 * the error goes to the descriptor open then: one opened after it was told learns nothing. The
 * order that a race gives by chance is held here: the first flush waits for both removals, and the
 * second save opens its descriptor once the first one was answered. GATE=0 fails no flush. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t moved = PTHREAD_COND_INITIALIZER;
static int removed, opened, answered;
static int ours(int fd) {
    struct stat a, b;
    const char *folder = getenv("FOLDER");
    return folder && !fstat(fd, &a) && !stat(folder, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev;
}
static void until(int *what, int count) {
    struct timespec end;
    clock_gettime(CLOCK_REALTIME, &end);
    end.tv_sec += 10;
    while (*what < count)
        if (pthread_cond_timedwait(&moved, &lock, &end)) { fputs("the order was not reached\n", stderr); _exit(3); }
}
static int open_in(const char *call, int dir, const char *name, int flags, int mode) {
    int (*real)(int, const char *, int, ...) = dlsym(RTLD_NEXT, call);
    if (!strcmp(name, ".") && ours(dir)) {
        pthread_mutex_lock(&lock);
        /* A library that opens it before the removal is not held up: it learns of the error. */
        if (opened++ == 1 && removed == 2) until(&answered, 1);
        pthread_mutex_unlock(&lock);
    }
    return real(dir, name, flags, mode);
}
int openat(int dir, const char *name, int flags, ...) {
    va_list l; va_start(l, flags); int mode = va_arg(l, int); va_end(l);
    return open_in("openat", dir, name, flags, mode);
}
int openat64(int dir, const char *name, int flags, ...) {
    va_list l; va_start(l, flags); int mode = va_arg(l, int); va_end(l);
    return open_in("openat64", dir, name, flags, mode);
}
int unlinkat(int fd, const char *name, int flags) {
    int (*real)(int, const char *, int) = dlsym(RTLD_NEXT, "unlinkat");
    int in = ours(fd), done = real(fd, name, flags), code = errno;
    pthread_mutex_lock(&lock);
    if (in && !done) { printf("removed %s\n", name); fflush(stdout); removed++; pthread_cond_broadcast(&moved); }
    pthread_mutex_unlock(&lock);
    errno = code;
    return done;
}
int fsync(int fd) {
    int (*real)(int) = dlsym(RTLD_NEXT, "fsync");
    if (!ours(fd)) return real(fd);
    pthread_mutex_lock(&lock);
    int first = answered == 0;
    if (first) until(&removed, 2);
    int fails = first && strcmp(getenv("GATE"), "0");
    printf("a flush of the folder %s\n", fails ? "fails, and both removals are lost" : "goes through");
    fflush(stdout);
    answered++;
    pthread_cond_broadcast(&moved);
    pthread_mutex_unlock(&lock);
    if (fails) { errno = EIO; return -1; }
    return real(fd);
}
