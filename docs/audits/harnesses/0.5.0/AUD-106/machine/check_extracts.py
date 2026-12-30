#!/usr/bin/env python3
"""Three rules over the extracts of `deep-checks machine-code`, the same for every target:

1. compare: in a comparison no branch is taken on a byte or on the answer collected so far; and the
   extracts hold the comparison itself, not only a call of it.
2. wipe: a drop fills memory with zeros (a call of memset or bzero, or stores of 0), itself or in a
   function of the library that it calls and that was extracted too; giving the pages back to the
   system does not count.
3. clearing: `with_cleared_stack` calls both passes, zeroes the vector registers before and after
   them, and each step of a pass fills its 4 KiB with zeros.

The consumer's planted faults must break their rule in every archive, or the script fails: a rule
that finds nothing there shows nothing elsewhere. The rules see what sets a branch's condition, not
where that value came from; following a value back is the reader's work (table.md).

Use: check_extracts.py EXTRACTS     (the folder with one .md and one folder of .s per archive)
"""

import pathlib
import re
import sys

SETS_FLAGS = re.compile(r"(cmp|test|sub|add|dec|inc|and|or|xor|neg|sh[lr]|bt)[a-z]*$")


def sections(report):
    """The functions of a report: name, text of its section, its listing."""
    folder = report.with_suffix("")
    listings = {}
    for path in folder.glob("*.s"):
        name, _, body = path.read_text().partition("\n")
        listings[name.rstrip(":")] = [line.split("#")[0].split("//")[0].split() for line in body.splitlines()]
    for part in report.read_text().split("\n## ")[1:]:
        name = part.split("\n", 1)[0].strip("`")
        yield name, part, listings.get(name, [])


def machine(report):
    for name in ("wasm32", "aarch64", "x86_64"):
        if name in report.name:
            return name
    sys.exit(f"{report.name}: no rules for this processor")


def branches_on_bytes(listing, kind):
    """Conditional branches whose condition a byte, or the answer so far, sets."""
    found, sets, before = [], None, []
    for words in listing:
        if not words:
            continue
        name, operands = words[0], " ".join(words[1:])
        if kind == "x86_64":
            if re.match(r"j(?!mp)", name) and sets and sets.split()[0].endswith("b"):
                found.append(f"{sets}; {name}")
            if SETS_FLAGS.match(name):
                sets = f"{name} {operands}"
        elif kind == "aarch64":
            if name.startswith("b.") and sets and re.search(r"\bw\d", sets):
                found.append(f"{sets}; {name}")
            if re.match(r"(cbn?z|tbn?z)$", name) and operands.startswith("w"):
                found.append(f"{name} {operands}")
            if re.match(r"(cmp|cmn|tst|subs|adds|ands|ccmp)$", name):
                sets = f"{name} {operands}"
        elif name == "br_if":
            made_by = [step.split()[0] for step in before[-2:]]
            if made_by[-1] == "call" or made_by[-1] == "i32.and" or "i32.load8_u" in made_by:
                found.append("; ".join([*before[-2:], name]))
        before.append(f"{name} {operands}".strip())
    return found


def fills_with_zeros(section, listing, kind):
    if re.search(r"`_?(memset|bzero|__bzero)`", section):
        return True
    steps = [" ".join(words) for words in listing if words]
    if kind == "wasm32":
        return any(a.endswith(".const 0") and ".store" in b for a, b in zip(steps, steps[1:]))
    if kind == "aarch64":
        return any(re.match(r"stu?r[bh]? [wx]zr", step) for step in steps)
    return any(re.match(r"mov[bwlq] \$0x0, .*\(", step) for step in steps)


def compares_bytes(section, listing, kind):
    steps = [" ".join(words) for words in listing if words]
    loads = {"x86_64": r"cmpb .*\(", "aarch64": r"ldrb ", "wasm32": r"i32\.load8_u "}[kind]
    return any(re.match(loads, step) for step in steps)


def reaches(name, functions, kind, wanted, depth=3):
    """Whether a function does what is wanted, itself or in what it calls."""
    section, listing = functions[name]
    if wanted(section, listing, kind):
        return True
    called = [other for other in functions if f"`{other}`" in section.split("\n", 1)[1]]
    return depth > 0 and any(
        reaches(other, functions, kind, wanted, depth - 1)
        for other in called
        if other != name and "Pages as core::ops::drop::Drop" not in other
    )


def clears(section, listing, kind):
    """What is missing of a clearing: the two passes, the registers before and after them."""
    missing = [name for name in ("first_pass", "half_a_step_lower") if name not in section]
    if kind == "wasm32":
        # The calls of a module are numbers: the work, the first pass and the second.
        calls = sum(words[0] == "call" for words in listing if words)
        return [] if calls == 3 else [f"{calls} calls in place of 3"]
    steps = [" ".join(words) for words in listing if words]
    for number in range(6 if kind == "x86_64" else 32):
        zeroed = rf"xorps %xmm{number}, %xmm{number}" if kind == "x86_64" else rf"movi v{number}\.16b,"
        if sum(bool(re.match(zeroed, step)) for step in steps) < 2:
            missing.append(f"vector register {number} not zeroed twice")
    return missing


def main():
    reports = sorted(pathlib.Path(sys.argv[1]).glob("*.md"))
    if not reports:
        sys.exit("no report here")
    failed = False
    for report in reports:
        kind, seen, broken, wrong = machine(report), {}, set(), []
        functions = {name: (part, lines) for name, part, lines in sections(report) if lines}
        for whole, (section, listing) in functions.items():
            name = whole.lstrip("_")  # Apple's symbols begin with one more.
            if "equal" in name or name.startswith("subtle::"):
                bad = branches_on_bytes(listing, kind)
                if not name.startswith("subtle::") and not reaches(whole, functions, kind, compares_bytes):
                    bad.append("no comparison of bytes in the extracts")
                rule = "compare"
            elif "drop_" in name or "lost_wipe" in name or name.split("::<")[0].endswith("clear_steps"):
                bad = [] if reaches(whole, functions, kind, fills_with_zeros) else ["no fill with zeros"]
                rule = "wipe"
            elif "with_cleared_stack_steps::<" in name.split("::{")[0] and "below_cushion" not in name \
                    and "stack::run" not in name or name == "control_uncleared_stack":
                bad = clears(section, listing, kind)
                rule = "clearing"
            else:
                continue
            if name.startswith("control_"):
                if bad:
                    broken.add(rule)
            else:
                seen.setdefault(rule, set()).add(name)
                wrong += [f"{name}: {what}" for what in bad]
        for rule, least in {"compare": 5, "wipe": 4, "clearing": 2}.items():
            if rule not in broken:
                wrong.append(f"the planted fault of the rule '{rule}' was not found")
            if len(seen.get(rule, ())) < least:
                wrong.append(f"{len(seen.get(rule, ()))} functions under the rule '{rule}', not {least}")
        counts = ", ".join(f"{rule} {len(names)}" for rule, names in sorted(seen.items()))
        print(f"{report.stem}: {counts}; {'as it should be' if not wrong else 'WRONG'}")
        for line in wrong:
            print(f"  {line}")
        failed |= bool(wrong)
    sys.exit(failed)


main()
