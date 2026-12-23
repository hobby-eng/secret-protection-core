"""Runs `PROGRAM CASE` for each case on a pseudo-terminal of its own; prints how it ended, whether the
screen was left (ESC[?1049l), and what it said after the entry."""
import os, pty, resource, signal, sys, time, select
program, cases = sys.argv[1], sys.argv[2:]
for case in cases:
    pid, controller = pty.fork()
    if pid == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        os.environ["TERM"] = "xterm"
        os.execv(program, [program, case])
    seen, end = b"", time.time() + 10
    status = None
    while time.time() < end:
        ready, _, _ = select.select([controller], [], [], 0.05)
        if ready:
            try: seen += os.read(controller, 65536)
            except OSError: pass
        if status is None:
            done, got = os.waitpid(pid, os.WNOHANG)
            if done: status = got; end = min(end, time.time() + 0.2)
    if status is None:
        os.kill(pid, signal.SIGKILL); _, status = os.waitpid(pid, 0)
    os.close(controller)
    how = signal.Signals(os.WTERMSIG(status)).name if os.WIFSIGNALED(status) else f"exit {os.WEXITSTATUS(status)}"
    print(f"{case:10} {how:8} entered={seen.count(b'\x1b[?1049h')} left={seen.count(b'\x1b[?1049l')} {seen[-150:]!r}")
