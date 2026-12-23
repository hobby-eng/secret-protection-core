# Runs suspend_loop in each role on a pseudo-terminal, in a process group of its own; one SIGTSTP
# for the roles that read; continues every stop; `q` after a second.
import os, signal, subprocess, sys, time
for role in ["read-main", "read-thread", "read-protected", "command-main", "command-thread",
             "command-main-interrupt", "command-thread-interrupt"]:
    controller, terminal = os.openpty()
    child = subprocess.Popen(["./suspend_loop", role], stdin=terminal, stdout=subprocess.PIPE,
                             process_group=0, text=True)
    os.close(terminal)
    child.stdout.readline()
    time.sleep(0.2)
    start, stops, asked, typed = time.time(), 0, False, False
    while True:
        pid, status, usage = os.wait4(child.pid, os.WNOHANG | os.WUNTRACED)
        now = time.time() - start
        if pid and os.WIFSTOPPED(status):
            stops += 1
            time.sleep(0.05)
            os.kill(child.pid, signal.SIGCONT)
        elif pid:
            break
        if role.startswith("read") and not asked:
            os.kill(child.pid, signal.SIGTSTP)
            asked = True
        if role.startswith("read") and now > 1 and not typed:
            os.write(controller, b"q")
            typed = True
        if now > 8:
            os.kill(child.pid, signal.SIGKILL)
        time.sleep(0.002)
    print(f"{role}: stopped {stops} times; {child.stdout.read().strip()}; "
          f"{now:.2f} s, processor {usage.ru_utime + usage.ru_stime:.2f} s")
    os.close(controller)
