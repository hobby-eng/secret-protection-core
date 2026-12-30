"""A private screen beneath an interactive bash, ended by Ctrl+C with no handler: what the person is left with."""
import pty, time
from ptylib import *
def step(master, keys, wait=0.5):
    if keys:
        os.write(master, keys)
    out, late = b"", time.monotonic() + wait
    while time.monotonic() < late:
        if select.select([master], [], [], 0.05)[0]:
            try:
                out += os.read(master, 65536)
            except OSError:
                break
    return out
pid, master = pty.fork()
if pid == 0:
    os.environ.update(TERM="xterm", PS1="PROMPT ")
    os.execv("/bin/bash", ["bash", "--norc", "--noprofile", "-i"])
step(master, b"", 0.7)
up = step(master, CHILD.encode() + b" screen 3>/dev/null 4< <(sleep 6)\n", 0.8)
after = step(master, b"\x03", 0.8)
print("up:", up[up.find(b"\x1b[?1049h"):])
print("after Ctrl+C:", after)
print("left the alternate screen:", b"\x1b[?1049l" in after)
back = step(master, b"tput rmcup\n", 0.5)
print("tput rmcup leaves it:", b"\x1b[?1049l" in back)
step(master, b"exit\n", 0.3)
os.waitpid(pid, 0)
