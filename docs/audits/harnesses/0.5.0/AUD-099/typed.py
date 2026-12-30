"""What a hidden line takes of keys sent as sequences, and what a terminal shows of it after the
program was stopped by another one and continued by `fg`, for AUD-099-API002 and SEC001. WORK: a new
folder on a disk. Needs Bash. Usage: python3 -B typed.py [CRATE], the crate around this file unless
told otherwise. Exit 0 where no key is lost without a word and nothing typed is shown."""
import os, pty, select, signal, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__)); WORK = os.path.realpath(os.environ["WORK"])
PROGRAM = subprocess.run(["bash", f"{here}/program.sh", "typed", *sys.argv[1:2]], check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
REPORT = f"{WORK}/typed-report.txt"

def terminal(words):
    if os.path.exists(REPORT): os.remove(REPORT)
    child, terminal = pty.fork()
    if child == 0: os.execve(words[0], words, {"PATH": "/usr/bin:/bin", "TERM": "xterm", "PS1": "$ ", "HOME": WORK})
    return child, terminal

def shown(terminal, seconds):
    said, end = b"", time.time() + seconds
    while select.select([terminal], [], [], max(0, end - time.time()))[0]:
        try: more = os.read(terminal, 4096)
        except OSError: break
        if not more: break
        said += more
    return said

def report(): return open(REPORT).read() if os.path.exists(REPORT) else "still reading"

def line(keys):
    child, end = terminal([PROGRAM, REPORT]); shown(end, 0.3); os.write(end, keys); shown(end, 0.4); got = report()
    if got == "still reading": os.kill(child, signal.SIGKILL)
    os.waitpid(child, 0); os.close(end); return got

bad = 0
ENTERED, CANCELLED, REFUSED = 'Ok(Entered) "%s"', "Ok(Cancelled)", 'Err(InvalidData) ""'
for name, keys, right in [
    ("letters", b"abc\r", ENTERED % "abc"),
    ("the keypad in application mode, with its Enter", b"\x1bOq\x1bOr\x1bOs\x1bOM", ENTERED % "123"),
    ("letters and the keypad", b"abc\x1bOq\x1bOr\x1bOs\r", ENTERED % "abc123"),
    ("the keypad's . - + *", b"x\x1bOn\x1bOm\x1bOk\x1bOjy\r", ENTERED % "x.-+*y"),
    ("Shift and Space, xterm's form", b"a\x1b[27;2;32~b\r", ENTERED % "a b"),
    ("a letter, kitty's form", b"x\x1b[97;1uy\r", ENTERED % "xay"),
    ("Ctrl+C, kitty's form", b"x\x1b[99;5u", CANCELLED),
    ("an arrow", b"ab\x1b[D\r", ENTERED % "ab"),
]:
    got = line(keys); wrong = not got.startswith(right) and got != REFUSED; bad += wrong
    print(f"{'WRONG' if wrong else 'right'}: {name}: {got}", flush=True)

child, end = terminal(["/bin/bash", "--norc", "--noprofile", "-i"]); shown(end, 0.6)
os.write(end, f"{PROGRAM} {REPORT}\r".encode()); shown(end, 0.6)
job = int(open(f"/proc/{child}/task/{child}/children").read().split()[0]); os.kill(job, signal.SIGSTOP); shown(end, 0.6)
os.write(end, b"fg\r"); shown(end, 0.6); os.write(end, b"made-up"); seen = b"made-up" in shown(end, 0.6)
os.write(end, b"\r"); shown(end, 0.6); os.write(end, b"exit\r"); shown(end, 0.4); os.close(end)
os.kill(child, signal.SIGKILL); os.waitpid(child, 0); bad += seen
print(f"{'WRONG' if seen else 'right'}: stopped by SIGSTOP and continued by fg: what is typed is {'shown' if seen else 'not shown'}; {report()}")
sys.exit(1 if bad else 0)
