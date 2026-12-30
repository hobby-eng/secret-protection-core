"""A program in a background group of a terminal is stopped at what it does to the terminal;
SIGTERM and SIGCONT, as `kill %1` of a shell or `timeout` in a script send them, should then end it.

    python3 background_reading.py <program> [argument]
    control: python3 background_reading.py /usr/bin/stty -echo

Prints how the program was stopped first, and what became of it within two seconds after the two
signals. The control is stopped by SIGTTOU, then ended by SIGTERM. The reading, by FUN004, is stopped
by SIGTTOU both times and lives on until SIGKILL.
"""
import os
import pty
import signal
import sys
import time


def told(status):
    if os.WIFSTOPPED(status):
        return "stopped by " + signal.Signals(os.WSTOPSIG(status)).name
    if os.WIFSIGNALED(status):
        return "ended by " + signal.Signals(os.WTERMSIG(status)).name
    return f"ended with {os.WEXITSTATUS(status)}"


pid, master = pty.fork()
if pid == 0:
    # The leader of a new session, whose terminal this is, in the foreground.
    signal.signal(signal.SIGTTOU, signal.SIG_DFL)
    child = os.fork()
    if child == 0:
        os.setpgid(0, 0)  # a background group, as a shell gives `program &`
        os.execv(sys.argv[1], sys.argv[1:])
    try:
        os.setpgid(child, child)
    except OSError:
        pass
    _, status = os.waitpid(child, os.WUNTRACED)
    print("first:", told(status))
    if os.WIFSTOPPED(status):
        os.kill(child, signal.SIGTERM)
        os.kill(child, signal.SIGCONT)
        last = "running"
        until = time.monotonic() + 2
        while time.monotonic() < until:
            done, status = os.waitpid(child, os.WUNTRACED | os.WNOHANG)
            if done:
                last = told(status)
                if not os.WIFSTOPPED(status):
                    break
            time.sleep(0.02)
        print("after SIGTERM and SIGCONT:", last)
        if last.startswith(("stopped", "running")):
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
    sys.stdout.flush()
    os._exit(0)
shown = b""
while True:
    try:
        some = os.read(master, 4096)
    except OSError:
        break
    if not some:
        break
    shown += some
os.waitpid(pid, 0)
print(shown.decode(errors="replace").replace("\r\n", "\n"), end="")
