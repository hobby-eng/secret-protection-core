#!/usr/bin/env python3
"""namespaces.py LIBRARY-LOG ISOLATION-LOG: whether the tests that need user namespaces ran whole, from
what the two test programs wrote. Each test named here has to be there once and to be a plain `ok`, and
no other may have failed or have left something out for want of a namespace. Prints what is wrong; exit
1 where something is. `--examples` tries it on one whole log and on that with one thing changed at a
time."""
import re, sys

OWN = "_in_a_process_of_its_own"
NEEDED = {
    "library": [
        f"os::unix::root::tests::three_ids_that_show_as_nobodys_may_be_three_users{OWN}",
        f"os::unix::front::tests::a_namespace_without_numbers_tells_who_is_in_front{OWN}",
    ],
    # Those that left something out, or were left out, in a run whose every user namespace was refused.
    "isolation": [
        "IDs that map to root's only inside a user namespace are no root's",
        "a process is isolated, and as a whole where its system can tell",
        "a program started in a user namespace reads its memory unknown and starts no worker",
        "a report made again in a user namespace that maps the user says the same",
        "a PID namespace of its own leaves the reading of memory unknown",
        "a call made once the program has threads says what the first one said",
        "a program behind another on its terminal is ended by a signal, or goes on in front",
        "a screen left in a PID namespace of its own leaves one thread",
    ],
}
# The library's tests write what they leave out on a line of its own, without their name.
LEFT_OUT = re.compile(r"^not checked here: (.*)$", re.M)
WANT = re.compile(r"namespace|nobody|\bmap(s|ped)?\b", re.I)


def wrong(program, text):
    results = re.findall(r"^test (.+?) \.\.\. (.*)$", text, re.M)
    told = [f"{name}: {result}" for name, result in results if result == "FAILED"]
    for name in NEEDED[program]:
        found = [result for one, result in results if one == name]
        if found != ["ok"]:
            told.append(f"{name}: {', '.join(found) or 'did not run'}")
    told += [f"{name}: {result}" for name, result in results
             if name not in NEEDED[program] and result not in ("ok", "FAILED") and WANT.search(result)]
    # Every test that the library's program runs here is in that filter: whatever is left out counts.
    told += [f"left out: {what}" for what in LEFT_OUT.findall(text) if program == "library"]
    if not results or program == "library" and not re.search(r"^test result: ok\.", text, re.M):
        told.append("the program did not come to its end")
    return told


def examples():
    for program, needed in NEEDED.items():
        end = "test result: ok. 3 passed\n" if program == "library" else ""
        lines = [f"test {name} ... ok\n" for name in [*needed, "another"]]
        whole = "".join(lines) + end
        assert not wrong(program, whole), wrong(program, whole)
        assert not wrong(program, whole + "test a third ... ignored, no such processor\n")
        for line in lines[:-1]:
            name = line[:-len("ok\n")]
            for other in ("", f"{name}ignored, a reason\n", f"{name}FAILED\n", line * 2,
                          f"{name}ok, but not checked here: nested lock ownership: refused\n"):
                assert wrong(program, whole.replace(line, other)), other
        assert wrong(program, whole + "test a third ... FAILED\n")
        assert wrong(program, whole + "test a third ... ignored, no user namespace of its own\n")
        assert wrong(program, "")
    whole = "".join(f"test {name} ... ok\n" for name in NEEDED["library"])
    assert wrong("library", whole)
    assert wrong("library", f"not checked here: a part\n{whole}test result: ok. 2 passed\n")


examples()
if sys.argv[1:] != ["--examples"]:
    found = [line for program, log in zip(NEEDED, sys.argv[1:], strict=True)
             for line in wrong(program, open(log, errors="replace").read())]
    print(*(f"  {line[:200]}" for line in found), sep="\n", end="\n" if found else "")
    sys.exit(1 if found else 0)
