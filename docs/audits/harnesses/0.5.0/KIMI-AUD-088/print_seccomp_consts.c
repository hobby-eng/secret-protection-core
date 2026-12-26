#define _GNU_SOURCE 1
#include <stdio.h>
#include <fcntl.h>
#include <asm/termbits.h>
#include <sys/ioctl.h>

int main(void) {
    printf("{\"TCGETS\":%lu,\"TCSETS\":%lu,\"TCSETSW\":%lu,\"TCSETSF\":%lu,"
           "\"TCGETS2\":%lu,\"TCSETS2\":%lu,\"TCSETSW2\":%lu,\"TCSETSF2\":%lu,"
           "\"TIOCGWINSZ\":%lu,\"TCFLSH\":%lu,\"TCIFLUSH\":%lu,"
           "\"O_WRONLY\":%d,\"O_RDWR\":%d,\"O_CREAT\":%d,\"O_EXCL\":%d,\"O_TRUNC\":%d,"
           "\"O_APPEND\":%d,\"O_CLOEXEC\":%d,\"O_NOFOLLOW\":%d,\"O_LARGEFILE\":%d,\"O_ASYNC\":%d}\n",
           (unsigned long)TCGETS, (unsigned long)TCSETS, (unsigned long)TCSETSW, (unsigned long)TCSETSF,
           (unsigned long)TCGETS2, (unsigned long)TCSETS2, (unsigned long)TCSETSW2, (unsigned long)TCSETSF2,
           (unsigned long)TIOCGWINSZ, (unsigned long)TCFLSH, (unsigned long)TCIFLUSH,
           O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC,
           O_APPEND, O_CLOEXEC, O_NOFOLLOW, O_LARGEFILE, O_ASYNC);
    return 0;
}
