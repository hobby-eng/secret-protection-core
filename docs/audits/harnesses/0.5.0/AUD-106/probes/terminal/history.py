"""The same beneath an interactive bash: what the shell makes of the rest."""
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
hist = os.path.join(HERE, "history.txt")
if os.path.exists(hist): os.unlink(hist)
pid, master = pty.fork()
if pid == 0:
    os.environ.update(TERM="xterm", PS1="PROMPT ", HISTFILE=hist, LC_ALL="C")
    os.execv("/bin/bash", ["bash", "--norc", "--noprofile", "-i"])
step(master, b"", 0.7)
step(master, CHILD.encode() + b" line 64 3>/dev/null 4</dev/null\n", 0.5)
shown = b""
for key in "geheim\u00dfwort-am-ende\r".encode("latin-1"):
    shown += step(master, bytes([key]), 0.06)
shown += step(master, b"", 0.5)
print("shown while the password was typed:", shown)
step(master, b"exit\n", 0.4)
os.waitpid(pid, 0)
print("the shell's history:", open(hist, "rb").read().replace(CHILD.encode(), b"child"))
