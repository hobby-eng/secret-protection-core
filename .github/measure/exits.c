// Children that exit with a status of their own while their parent stops them again and again: with
// what number does the system tell of a stop that meets the exit? Usage: exits SECONDS
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
  time_t end = time(NULL) + (argc > 1 ? atoi(argv[1]) : 10);
  long children = 0, by_signal = 0, by_status = 0, other = 0, same = 0, not_same = 0, stuck = 0;
  long of_code[7] = {0};
  for (; time(NULL) < end; children++) {
    int code = (int)(children % 7);
    pid_t id = fork();
    if (id < 0) { perror("fork"); return 2; }
    if (id == 0) {
      setpgid(0, 0);
      for (volatile int i = 0; i < (int)(children % 40) * 100; i++) {}
      _exit(code);
    }
    setpgid(id, id);
    int told = -1;
    time_t begun = time(NULL);
    for (;;) {
      int status = 0;
      pid_t waited = waitpid(id, &status, WNOHANG | WUNTRACED);
      if (waited == 0) {
        if (time(NULL) > begun + 10) { stuck++; kill(id, SIGKILL); kill(id, SIGCONT); begun = time(NULL); }
        if (rand() % 3 == 0) usleep(rand() % 40);
        kill(id, SIGTSTP);
        continue;
      }
      if (waited != id) { perror("waitpid"); return 2; }
      if (WIFSTOPPED(status)) {
        int number = WSTOPSIG(status);
        if (number == SIGTSTP) by_signal++;
        else if (number == code << 8 && told == -1) { by_status++; of_code[code]++; told = number; }
        else { other++; printf("another number: %d of code %d\n", number, code); }
        kill(id, SIGCONT);
        continue;
      }
      if (told != -1) { if (told == status) same++; else not_same++; }
      if (!WIFEXITED(status) || WEXITSTATUS(status) != code) printf("another end: %#x of code %d\n", status, code);
      break;
    }
  }
  printf("children %ld; stops told with SIGTSTP %ld, with the exit's status %ld (of the codes 0 to 6:", children, by_signal, by_status);
  for (int i = 0; i < 7; i++) printf(" %ld", of_code[i]);
  printf("), with another number %ld; the end after such a stop had the same status %ld times, another %ld times; stuck %ld\n", other, same, not_same, stuck);
  return 0;
}
