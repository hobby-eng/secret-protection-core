"""Observe an actual job-control stop and resume only the child we created."""

import os
import signal
import subprocess
import sys
import time


def check(program):
    """The session leader stays running and each wait has a deadline."""
    if os.getsid(0) != os.getpid():
        raise RuntimeError("launch through setsid --fork --wait")
    with subprocess.Popen(
        [program],
        env={"SPC_TEST_CONTROLLER": str(os.getpid())},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        process_group=0,
    ) as child:
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                state = os.waitid(
                    os.P_PID,
                    child.pid,
                    os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT,
                )
                if state is None:
                    time.sleep(0.01)
                    continue
                if state.si_code != os.CLD_STOPPED or state.si_status != signal.SIGTSTP:
                    raise RuntimeError(f"expected SIGTSTP, observed {state}")
                child.send_signal(signal.SIGCONT)
                output, error = child.communicate(timeout=5)
                expected = b"refusals, empty line, restartable handlers and resume passed\n"
                if child.returncode or output != expected or error:
                    raise RuntimeError((child.returncode, output, error))
                print("Observed SIGTSTP and resumed one child. " + output.decode().strip())
                return
            raise TimeoutError("no stop observed")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


if __name__ == "__main__":
    check(sys.argv[1])

