"""Every key that a terminal description of this system names, typed in the middle of a line."""
import glob, re, subprocess, sys, time
from ptylib import *

def decode(text):
    out, i = bytearray(), 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            n = text[i + 1]
            simple = {"E": 27, "e": 27, "n": 10, "l": 10, "r": 13, "t": 9, "b": 8, "f": 12, "s": 32, "a": 7,
                      "^": 94, "\\": 92, ",": 44, ":": 58}
            if n in simple:
                out.append(simple[n]); i += 2
            elif n in "01234567":
                m = re.match(r"[0-7]{1,3}", text[i + 1:]).group()
                out.append(int(m, 8) & 255); i += 1 + len(m)
            else:
                out.append(ord(n) & 255); i += 2
        elif c == "^":
            out.append(127 if text[i + 1] == "?" else ord(text[i + 1]) & 31); i += 2
        elif c == "$" and text[i:i + 2] == "$<":
            i = text.index(">", i) + 1
        else:
            out.append(ord(c) & 255); i += 1
    return bytes(out)

names = sorted({p.split("/")[-1] for base in ("/usr/share/terminfo", "/lib/terminfo", "/etc/terminfo") for p in glob.glob(base + "/?/*")})
found = {}
for name in names:
    text = subprocess.run(["infocmp", "-1", "-x", name], capture_output=True, text=True).stdout
    for line in text.splitlines():
        m = re.match(r"\t(k[A-Za-z0-9_]+|kf\d+)=(.*),$", line)
        if m and m.group(1) not in ("kmous",):
            found.setdefault(decode(m.group(2)), []).append((name, m.group(1)))
print(len(names), "terminals,", len(found), "sequences")

run = Run("lines", 256)
run.until(b"start\n")
count = run.said.count(b"\n")
odd = 0
for seq, where in sorted(found.items()):
    if not seq or seq[0] != 0x1b:
        continue
    assert run.hidden(), "not hidden"
    os.write(run.master, b"a" + seq + b"b\r")
    late = time.monotonic() + 0.4
    while run.said.count(b"\n") == count and time.monotonic() < late:
        run.pump(0.001)
    swallowed = ""
    if run.said.count(b"\n") == count:
        os.write(run.master, b"wxyz\r")
        swallowed = " AND THE ENTER WAS LOST;"
        late = time.monotonic() + 2
        while run.said.count(b"\n") == count and time.monotonic() < late:
            run.pump(0.001)
    count += 1
    said = run.said.decode().strip().split("\n")[-1]
    if said != "Ok(Entered) " + b"ab".hex():
        odd += 1
        got = said
        m = re.match(r"Ok\(Entered\) ([0-9a-f]*)$", said)
        if m:
            got = "line " + repr(bytes.fromhex(m.group(1)))
        caps = sorted({c for _, c in where})
        terms = sorted({t for t, _ in where})
        print(f"{seq!r:22} {got:28}{swallowed} {','.join(caps)[:40]:40} {len(terms)}: {','.join(terms)[:110]}")
print("others than the plain line:", odd)
run.child.kill(); run.child.wait(); run.close()
