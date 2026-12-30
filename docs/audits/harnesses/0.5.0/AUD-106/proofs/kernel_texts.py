#!/usr/bin/env python3
"""Looks how this Linux kernel writes a name from outside in three texts of /proc (rows 21, 24, 25).

A thread's name with a bracket and a line break, and a mapped file whose name holds a line break and
the text of another record. Ends with 1 where the kernel writes one so that it could be read as a
record of its own. With the argument `fault` it reads the texts as a kernel would write them that
leaves line breaks as they are, and must end with 1.
"""

import ctypes
import mmap
import os
import sys
import tempfile

PR_SET_NAME = 15
name = b") S 1\nCapEff:"  # 13 bytes; the kernel keeps 15
if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_NAME, name, 0, 0, 0) != 0:
    sys.exit("the name was not set")

wrong = 0


def read(path):
    text = open(path, "rb").read()
    if sys.argv[1:] == ["fault"]:
        text = text.replace(b"\\012", b"\n").replace(b"\\n", b"\n")
    return text


def told(what, holds):
    global wrong
    wrong += not holds
    print("ok " if holds else "BAD", what)


# The calling thread's own records: the name is that of a thread.
stat = read("/proc/thread-self/stat")
told("stat holds the name as it is, bracket and line break", b"(" + name + b")" in stat)
rest = stat[stat.rindex(b")") + 1 :].split()
told("after its last bracket come a letter and numbers", len(rest[0]) == 1 and all(
    word.lstrip(b"-").isdigit() for word in rest[1:]))
told("and the parent's number stands second", int(rest[1]) == os.getppid())

status = read("/proc/thread-self/status").split(b"\n")
told("status: the name takes one line", status[0] == b"Name:\t) S 1\\nCapEff:")
told("status: one line begins with CapEff:", sum(line.startswith(b"CapEff:") for line in status) == 1)

with tempfile.TemporaryDirectory() as folder:
    path = os.path.join(os.fsencode(folder), b"a\nVmFlags: sh mw\n0-1 [stack]")
    with open(path, "wb+") as file:
        file.write(b"\0" * mmap.PAGESIZE)
        file.flush()
        held = mmap.mmap(file.fileno(), mmap.PAGESIZE)
        for text in ("maps", "smaps"):
            lines = read(f"/proc/self/{text}").split(b"\n")
            ours = [line for line in lines if b"VmFlags: sh mw\\012" in line]
            told(f"{text}: the file's name takes one line, its breaks written as \\012", len(ours) == 1
                 and ours[0].endswith(b"/a\\012VmFlags: sh mw\\0120-1 [stack]"))
            told(f"{text}: no line begins inside the name", not any(
                line.startswith(b"VmFlags: sh mw") and b"[stack]" in line or line.startswith(b"0-1 ")
                for line in lines))
        held.close()

print(f"{wrong} came out otherwise, on Linux {os.uname().release}")
sys.exit(1 if wrong else 0)
