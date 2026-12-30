"""AUD-082: reads the release assembly of the library for one target.

Usage: asm-read.py FILE.s

Wipes: `ZeroingAllocator`'s `dealloc` and `realloc`, and `Pages::wipe_any`, still fill the memory
and keep the barrier after it that stops the compiler from dropping the fill. Comparison:
`equal_bytes` takes the outcome of each byte into a register, hands it to the barrier of `subtle`
and branches on lengths and on the final answer alone. Prints the functions it read and exits 1
where one is missing or does not show this.
"""
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
functions = {}
for match in re.finditer(r"^(_R\S+):\n(.*?)^\.Lfunc_end\d+:", text, re.M | re.S):
    lines = [l.strip() for l in match[2].splitlines()]
    functions[match[1]] = [
        l for l in lines
        if l and (not l.startswith(".") or l.startswith(".L")) and not l.startswith((".cfi", ".loc"))
    ]


def one(ending):
    found = [name for name in functions if name.endswith(ending)]
    if len(found) != 1:
        sys.exit(f"{ending}: {len(found)} functions, one expected")
    return functions[found[0]]


bad = 0
for ending in ("11GlobalAlloc7dealloc", "11GlobalAlloc7realloc", "5Pages8wipe_any"):
    body = one(ending)
    fill = [i for i, l in enumerate(body) if "memset" in l]
    barrier = [i for i, l in enumerate(body) if re.match(r"(#|//|@)\s*APP|(#|//|@)APP", l)]
    good = bool(fill) and any(b > fill[0] for b in barrier)
    bad += not good
    print(f"{ending}: {'fill and barrier' if good else 'NOT SHOWN'}")
    print("\n".join("    " + l for l in body) if len(body) < 60 else f"    {len(body)} lines")

body = one("7compare11equal_bytes")
print("equal_bytes:")
print("\n".join("    " + l for l in body))
jump = re.compile(r"(j(?!mp)[a-z]+|b\.[a-z]+|cbn?z|tbn?z)\b")
byte = re.compile(r"cmpb\b|cmp\s+w\d+, w\d+|ccmp\b")
takes = re.compile(r"set[a-z]+\b|cset\b|csinc\b")
instructions = [l for l in body if not l.endswith(":") and not l.startswith(("#", "//"))]
compared = 0
for at, line in enumerate(instructions):
    if not byte.match(line):
        continue
    follow = next((l for l in instructions[at + 1:at + 4] if takes.match(l) or jump.match(l)), "")
    compared += 1
    if not takes.match(follow):
        bad += 1
        print(f"BRANCH after a byte comparison: {line} / {follow}")
barriers = sum("black_box" in l for l in body)
jumps = [l for l in instructions if jump.match(l)]
print(f"byte comparisons {compared}, barriers named {barriers}, conditional branches {len(jumps)}: {jumps}")
if compared == 0 or barriers == 0:
    bad += 1
    print("equal_bytes: NOT SHOWN")
sys.exit(bad > 0)
