"""Runs `PROGRAM CASE` for each case on a pseudo-terminal of its own; prints how it ended and whether
the terminal's ECHO flag is on before the start and after the end."""
import os, pty, resource, signal, sys, termios, time
program, cases = sys.argv[1], sys.argv[2:]
echo = lambda fd: bool(termios.tcgetattr(fd)[3] & termios.ECHO)
for case in cases:
    pid, controller = pty.fork()
    if pid == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        time.sleep(0.2)
        os.execv(program, [program, case])
    before = echo(controller)
    status, end = None, time.time() + 10
    while time.time() < end:
        done, got = os.waitpid(pid, os.WNOHANG)
        if done:
            status = got
            break
        time.sleep(0.01)
    if status is None:
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
    try:
        after = echo(controller)
    except termios.error as error:
        after = error
    os.close(controller)
    how = signal.Signals(os.WTERMSIG(status)).name if os.WIFSIGNALED(status) else f"exit {os.WEXITSTATUS(status)}"
    print(f"{case:10} {how:8} echo before={before} after={after}")
