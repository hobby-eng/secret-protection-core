"""A reading beneath a real interactive bash: an early end, Ctrl+Z at the prompt, kill -STOP and fg."""
import pty, re, subprocess, time
from ptylib import *
def step(master, keys, wait=0.5):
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
    os.environ["TERM"] = "xterm"; os.environ["PS1"] = "PROMPT "
    os.execv("/bin/bash", ["bash", "--norc", "--noprofile", "-i"])
step(master, b"", 0.7)
def state():
    return step(master, b"stty -a | tr ';' '\\n' | grep -o -- '-\\?\\becho\\b\\|-\\?\\bicanon\\b\\|-\\?\\bisig\\b' | tr '\\n' ' '; echo\n", 0.5).split(b"\r\n")[1:2]
print("before", state())
c = CHILD.encode()
print("a line", step(master, c + b" line 64 3>/dev/null 4</dev/null; echo code $?\n", 0.4)[-30:], step(master, b"secretone\r", 0.4)[-40:], state())
print("killed -STOP", step(master, c + b" line 64 3>/dev/null 4</dev/null\n", 0.4)[-20:])
child = int(subprocess.run(["pgrep", "-P", str(pid), "-f", "child line"], capture_output=True, text=True).stdout.split()[0])
os.write(master, b"part"); time.sleep(0.05)
os.kill(child, signal.SIGSTOP)
time.sleep(0.3)
print("  the shell is back", step(master, b"", 0.3)[-60:], state())
print("  fg", step(master, b"fg\n", 0.5)[-60:])
out = step(master, b"rest\r", 0.5)
print("  the rest typed", out[-60:], "shown" if b"rest" in out else "not shown", state())
out = step(master, b"exit\n", 0.3)
os.waitpid(pid, 0)
