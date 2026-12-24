"""Check test portability for ordinary inherited Unix signal masks on Linux."""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys


def executable(lines, label):
    binary, = re.findall(r"Running " + re.escape(label) + r" \((target/[^)]+)\)", lines)
    return str(Path(binary).resolve(strict=True))


def check(mode, log):
    lines = Path(log).read_text()
    fails = 0
    for label, role, sig in [
        ("unittests src/lib.rs", "", signal.SIGUSR2),
        ("tests/isolation/main.rs", "screen-prepared", signal.SIGUSR2),
        ("tests/worker.rs", "signalled", signal.SIGINT),
    ]:
        args = [executable(lines, label)]
        env = dict(os.environ, TERM="xterm")
        if role:
            env["SECRET_PROTECTION_CORE_TEST_ROLE"] = role
        else:
            args += ["--exact", "os::unix::terminal::tests::a_handler_on_the_reading_thread_ends_the_wait_and_leaves_the_line", "--test-threads=1"]
        old = signal.pthread_sigmask(signal.SIG_BLOCK if mode == "blocked" else signal.SIG_UNBLOCK, {sig})
        try:
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=env, start_new_session=True)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)
        try:
            out, err = proc.communicate(timeout=12 if role else 3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            print(label, sig.name, mode, "timeout")
            fails += 1
            continue
        success = proc.returncode == 0 and (bool(role) or b"1 passed" in out)
        print(label, sig.name, mode, "status", proc.returncode, "passed", success)
        if not success:
            print(err.decode(errors="replace")[:500])
            fails += 1
    return int(fails != 0)


if __name__ == "__main__":
    sys.exit(check(sys.argv[1], sys.argv[2]))
