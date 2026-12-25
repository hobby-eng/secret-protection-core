"""What a plain open and one as a folder answer at a named pipe that took the place of a folder just made."""
import errno, os, signal, tempfile
with tempfile.TemporaryDirectory() as base:
    at = os.path.join(base, "made"); os.mkdir(at, 0o700); os.rmdir(at); os.mkfifo(at)
    try: os.open(at, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e: print("as a folder:", errno.errorcode[e.errno])
    def late(*_): raise TimeoutError
    signal.signal(signal.SIGALRM, late); signal.alarm(3)
    try: os.open(at, os.O_RDONLY); print("plain: opened")
    except TimeoutError: print("plain: still waiting after 3 seconds")
