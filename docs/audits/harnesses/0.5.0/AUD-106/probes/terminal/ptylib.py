"""A pseudo-terminal and the probe's child on it. Made-up bytes only. ../run.sh sets WORK, a folder for the
files written here, and PROGRAMS, where Cargo put the programs."""
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time

HERE = os.environ["WORK"]
PROGRAMS = os.environ["PROGRAMS"]
CHILD = os.path.join(PROGRAMS, "debug/child")
TCGETS2 = 0x802C542A


def raw_settings(fd):
    """The kernel's whole termios2, byte for byte."""
    return fcntl.ioctl(fd, TCGETS2, b"\0" * 44)


class Run:
    def __init__(self, mode, *args, controlling=False, env=None, odd=None, child=CHILD, waits=True):
        self.master, self.slave = os.openpty()
        if odd:
            odd(self.slave)
        self.before = raw_settings(self.slave)
        self.say_r, say_w = os.pipe()
        go_r, self.go_w = os.pipe()
        environment = dict(os.environ, TERM="xterm")
        environment.update(env or {})
        slave = self.slave

        def setup():
            os.dup2(say_w, 100)
            os.dup2(go_r, 101)
            os.dup2(100, 3)
            os.dup2(101, 4)
            os.close(100)
            os.close(101)
            if controlling:
                os.setsid()
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.child = subprocess.Popen(
            [child, mode, *map(str, args)],
            stdin=slave, stdout=slave, stderr=slave,
            close_fds=False, preexec_fn=setup, env=environment,
        )
        os.close(say_w)
        os.close(go_r)
        self.said = b""
        self.shown = b""

    def pump(self, wait=0.0):
        """Takes what the terminal shows and what the child says."""
        ready, _, _ = select.select([self.master, self.say_r], [], [], wait)
        for fd in ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if fd == self.master:
                self.shown += data
            else:
                self.said += data
        return bool(ready)

    def until(self, word, seconds=10):
        late = time.monotonic() + seconds
        while word not in self.said:
            if time.monotonic() > late:
                return False
            self.pump(0.05)
        return True

    def hidden(self, seconds=10):
        """Until the terminal gives single keys without echo."""
        late = time.monotonic() + seconds
        while time.monotonic() < late:
            now = termios.tcgetattr(self.slave)
            if not now[3] & (termios.ECHO | termios.ICANON) and now[6][termios.VMIN] == 1:
                return True
            self.pump(0.001)
        return False

    def type(self, data):
        """Writes as the terminal takes it, as an emulator does with a paste."""
        os.set_blocking(self.master, False)
        at = 0
        late = time.monotonic() + 1.0
        while at < len(data) and time.monotonic() < late:
            try:
                at += os.write(self.master, data[at:])
            except BlockingIOError:
                self.pump(0.002)
        os.set_blocking(self.master, True)
        return at

    def go(self):
        os.write(self.go_w, b".")

    def end(self, seconds=15):
        late = time.monotonic() + seconds
        while self.child.poll() is None and time.monotonic() < late:
            self.pump(0.02)
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait()
            self.said += b"\nKILLED BY THE DRIVER"
        while self.pump(0.02):
            if not select.select([self.say_r], [], [], 0)[0]:
                pass
            before = (len(self.said), len(self.shown))
            self.pump(0.02)
            if (len(self.said), len(self.shown)) == before:
                break
        self.after = raw_settings(self.slave)
        return self.child.returncode

    def close(self):
        for fd in (self.master, self.slave, self.say_r, self.go_w):
            try:
                os.close(fd)
            except OSError:
                pass


def attr(slave, change):
    now = termios.tcgetattr(slave)
    change(now)
    termios.tcsetattr(slave, termios.TCSANOW, now)
