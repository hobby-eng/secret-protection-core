"""Functional test of a fresh pseudo-terminal and a normal command in a disposable child."""
import os
import pty
import select
import signal
import subprocess
import sys
import time


def trial(binary, case):
    master, slave = pty.openpty()
    try:
        command = case == "command"
        with subprocess.Popen([binary, case], stdin=subprocess.PIPE if command else slave,
                              stdout=subprocess.PIPE, text=True, start_new_session=True) as child:
            try:
                assert select.select([child.stdout], [], [], 3)[0], "missing acknowledgement"
                marker = child.stdout.readline().strip()
                if command:
                    assert marker == "ready"
                    child.send_signal(signal.SIGTSTP)
                    time.sleep(0.04)
                    answer, _ = child.communicate(input="go\n", timeout=3)
                    expected = "after true"
                else:
                    assert marker == "restored"
                    os.write(master, b"k\n")
                    answer, _ = child.communicate(timeout=3)
                    expected = 'after "k\\n"'
                assert child.returncode == 0
                return answer.strip(), expected
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    finally:
        os.close(slave)
        os.close(master)


if __name__ == "__main__":
    failures = 0
    for mode in ("key", "char", "command"):
        results = [trial(sys.argv[1], mode) for _ in range(8)]
        wrong = sum(a != b for a, b in results)
        print(mode, wrong, "mismatches out of", len(results), sorted(set(results)))
        failures += wrong
    sys.exit(int(failures != 0))
