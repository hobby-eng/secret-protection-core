"""Lines of any characters, typed at a hidden prompt in pieces cut anywhere: each comes as typed."""
import random, sys, time
from ptylib import *
rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 7)
rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 250
pools = ["abcXYZ019 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "\u00e9\u00df\u017c\u0451\u0416\u05d0\u0627\u4e2d\u6587\uac00", "e\u0301a\u0308\u200d\u200b\u00a0\u3000", "\U0001f600\U0001f469\u200d\U0001f4bb\U00020000\U0010fffd\ufeff"]
bad = 0
run = Run("lines", 64, controlling=True)
run.until(b"start\n")
count = run.said.count(b"\n")
for number in range(rounds):
    line, kept = b"", []
    size = 0
    for _ in range(rng.randrange(0, 24)):
        if rng.random() < 0.12:
            line += rng.choice([b"\x7f", b"\x08"])
            if kept:
                kept.pop()
        elif rng.random() < 0.05:
            line += rng.choice([b"\x1b[A", b"\x1bOP", b"\x1b[1;5C", b"\x1b[200~", b"\x1b[201~", b"\x1b[3~"])
        else:
            c = rng.choice(rng.choice(pools))
            line += c.encode()
            kept.append(c)
    expected = "".join(kept).encode()
    # The model of the limit: keys past it are counted, so the refusal comes only while one is out.
    whole = len(expected) <= 64
    assert run.hidden(), "not hidden"
    typed = line + rng.choice([b"\r", b"\n"])
    at = 0
    slow = rng.random() < 0.5
    while at < len(typed):
        n = rng.randrange(1, 4) if slow else rng.randrange(1, len(typed) + 1)
        os.write(run.master, typed[at:at + n])
        at += n
        if slow and rng.random() < 0.3:
            time.sleep(rng.random() * 0.004)
        if rng.random() < 0.05:
            # The window changes its size meanwhile.
            fcntl.ioctl(run.master, termios.TIOCSWINSZ, struct.pack("HHHH", 24 + rng.randrange(9), 80, 0, 0))
    late = time.monotonic() + 3
    while run.said.count(b"\n") == count and time.monotonic() < late:
        run.pump(0.001)
    if run.said.count(b"\n") == count:
        print("no answer", typed); bad += 1; break
    count += 1
    said = run.said.decode().strip("\n").split("\n")[-1]
    want = "Ok(Entered) " + expected.hex() if whole else "Err(InvalidInput) "
    if said != want:
        bad += 1
        print("typed", typed, "want", want, "got", said)
print("rounds", rounds, "bad", bad, "shown on the terminal", run.shown.replace(b"\r\n", b"")[:80])
run.child.kill(); run.child.wait(); run.close()
