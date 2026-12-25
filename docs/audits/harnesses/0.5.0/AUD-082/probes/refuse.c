/* SEC001: stands in for a kernel that refuses secret memory past the lock limit at mmap (Linux 6.5 to 7.2), and tells
   who took the memory that a program then lost. It asks for a private mapping of the secret file, which the file's own
   hook refuses at the same step, after the old mapping was taken away. It keeps the last refused places and every
   munmap that covers one, with the thread that made it; on SIGSEGV it says in whose place the address lies.
       gcc -shared -fPIC -O1 -o refuse.so refuse.c && LD_PRELOAD=./refuse.so PROGRAM */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#define KEPT 64
struct place { uintptr_t at, end; long thread; int given_back; uintptr_t back_at, back_end; long back_by; };
static struct place refused[KEPT];
static _Atomic long refusals, taken, given;
struct mapped { uintptr_t at, end; long thread; };
static struct mapped maps[4096];
static long me(void) { return syscall(SYS_gettid); }
void *mmap(void *at, size_t length, int prot, int flags, int file, off_t offset) {
    if (file >= 0 && (flags & MAP_SHARED)) {
        long mapped = syscall(SYS_mmap, at, length, prot, (flags & ~MAP_SHARED) | MAP_PRIVATE, file, offset);
        if (mapped != -1) return (void *)mapped;
        struct place p = { (uintptr_t)at, (uintptr_t)at + length, me(), 0, 0, 0, 0 };
        if (flags & MAP_FIXED) refused[refusals % KEPT] = p;
        refusals++;
        errno = EAGAIN; return MAP_FAILED;
    }
    long mapped = syscall(SYS_mmap, at, length, prot, flags, file, offset);
    if (mapped != -1 && !(flags & MAP_FIXED)) { struct mapped m = { (uintptr_t)mapped, (uintptr_t)mapped + length, me() }; maps[taken++ % 4096] = m; }
    return (void *)mapped;
}
void *mmap64(void *at, size_t length, int prot, int flags, int file, off_t offset) { return mmap(at, length, prot, flags, file, offset); }
int munmap(void *at, size_t length) {
    uintptr_t from = (uintptr_t)at, to = from + length;
    for (int i = 0; i < KEPT; i++)
        if (refused[i].at && !refused[i].given_back && from <= refused[i].at && to >= refused[i].end) {
            refused[i].back_at = from; refused[i].back_end = to; refused[i].back_by = me(); refused[i].given_back = 1; given++;
        }
    return (int)syscall(SYS_munmap, at, length);
}
static void fault(int number, siginfo_t *info, void *context) {
    (void)context;
    uintptr_t where = (uintptr_t)info->si_addr; char line[512]; int found = 0;
    for (long k = 0; k < KEPT; k++) {
        struct place p = refused[(refusals - 1 - k + KEPT * 1000000L) % KEPT];
        if (p.at && where >= p.at && where < p.end) {
            int n = snprintf(line, sizeof line, "the fault lies in the place of refusal %ld, %ld refusals before the last: refused to thread %ld, given back whole (%lu bytes for %lu) by thread %ld; the fault is thread %ld's\n",
                             refusals - k, k, p.thread, (unsigned long)(p.back_end - p.back_at), (unsigned long)(p.end - p.at), p.back_by, me());
            if (write(2, line, n) < 0) _exit(9);
            found = 1;
        }
    }
    int own = 0;
    for (int i = 0; i < 4096; i++) if (maps[i].at && where >= maps[i].at && where < maps[i].end && maps[i].thread == me()) own++;
    int n = snprintf(line, sizeof line, "%ld refusals in all, %s; the thread that faults had mapped that address itself %d times\n", (long)refusals, found ? "one of them explains it" : "none of them explains it", own);
    if (write(2, line, n) < 0) _exit(9);
    signal(number, SIG_DFL);
}
__attribute__((constructor)) static void watch(void) { struct sigaction a; memset(&a, 0, sizeof a); a.sa_sigaction = fault; a.sa_flags = SA_SIGINFO; sigaction(SIGSEGV, &a, 0); sigaction(SIGBUS, &a, 0); }
__attribute__((destructor)) static void tell(void) { fprintf(stderr, "%ld refusals\n", (long)refusals); }
