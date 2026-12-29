"""What a hidden line takes of keys told in kitty's form and of a Linux console's keypad, what a
reading does that goes on in the background, and what a stopped private screen answers, for
AUD-100-FUN006, FUN007, API002, API003 and API004. WORK: a new folder on a disk. Needs Bash. Usage:
python3 -B terminal.py [CRATE], the crate around this file unless told otherwise. Exit 0 where every
answer is right."""
import os, pty, select, signal, subprocess, sys, termios, time

here = os.path.dirname(os.path.abspath(__file__)); WORK = os.path.realpath(os.environ["WORK"])
PROGRAM = subprocess.run(["bash", f"{here}/program.sh", "terminal", *sys.argv[1:2]], check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
REPORT = f"{WORK}/terminal-report.txt"; bad = 0

def terminal(words):
    if os.path.exists(REPORT): os.remove(REPORT)
    child, end = pty.fork()
    if child == 0: os.execve(words[0], words, {"PATH": "/usr/bin:/bin", "TERM": "xterm", "PS1": "$ ", "HOME": WORK})
    return child, end

def shown(end, seconds):
    said, until = b"", time.time() + seconds
    while select.select([end], [], [], max(0, until - time.time()))[0]:
        try: more = os.read(end, 4096)
        except OSError: break
        if not more: break
        said += more
    return said

def report(): return open(REPORT).read().strip() if os.path.exists(REPORT) else ""

def over(child, end):
    try: os.kill(child, signal.SIGKILL)
    except ProcessLookupError: pass
    os.close(end); os.waitpid(child, 0)

def tell(name, right, said):
    global bad; bad += not right; print(f"{'right' if right else 'WRONG'}: {name}: {said}", flush=True)

REFUSED = 'Err(InvalidData) ""'
for name, keys, right in [
    ("two letters, each told as let go", b"a\x1b[97;1:3ub\x1b[98;1:3u\r", 'Ok(Entered) "ab"'),
    ("a letter let go, then Backspace", b"ab\x1b[98;1:3u\x7f\r", 'Ok(Entered) "a"'),
    ("the comma or the dot of a Linux console's keypad", b"1\x1bOn5\r", REFUSED),
]:
    child, end = terminal([PROGRAM, REPORT, "line"]); shown(end, 0.4); os.write(end, keys); shown(end, 0.5)
    tell(name, report() == right, report() or "still reading"); over(child, end)

child, end = terminal([PROGRAM, REPORT, "screen"]); shown(end, 0.6)
tell("a write to a stopped private screen", report() == "Err(Interrupted)", report()); over(child, end)

def stopped(case):
    """The program stopped by another one while it reads, after two keys, and Bash in front."""
    child, end = terminal(["/bin/bash", "--norc", "--noprofile", "-i"]); shown(end, 0.6)
    os.write(end, f"{PROGRAM} {REPORT} {case}\r".encode()); shown(end, 0.8); os.write(end, b"ab"); shown(end, 0.3)
    job = int(open(f"/proc/{child}/task/{child}/children").read().split()[0])
    os.kill(job, signal.SIGSTOP); shown(end, 0.6); return child, end, job

child, end, job = stopped("line")
os.write(end, b"bg\r"); shown(end, 0.6); os.write(end, b"echo made-up\r"); said = shown(end, 0.8)
tell("bg, then an order for the shell", b"\r\nmade-up" in said.replace(b"\x1b[?2004l\r", b"") and not report(), f"{said[-40:]!r}, {report() or 'still reading'}")
os.write(end, b"fg\r"); shown(end, 0.8); os.write(end, b"cd\r"); shown(end, 0.6)
tell("then fg and the rest of the word", report() == 'Ok(Entered) "abcd"', report() or "still reading"); over(child, end)

child, end, job = stopped("leaving"); before = termios.tcgetattr(end)
os.kill(job, signal.SIGCONT); shown(end, 0.6); same = termios.tcgetattr(end) == before
tell("a program that gave its terminal up, continued behind the shell", same and report().startswith("Err(") , f"the shell's settings {'stay' if same else 'are changed'}, {report() or 'still reading'}")
try: os.kill(job, signal.SIGKILL)
except ProcessLookupError: pass
over(child, end)
sys.exit(1 if bad else 0)
