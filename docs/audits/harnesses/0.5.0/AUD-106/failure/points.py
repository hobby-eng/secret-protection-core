#!/usr/bin/env python3
"""Names the source line of every call that can panic or end a program, in one crate's functions.

    points.py PROGRAM CRATE [TABLE]

`deep-checks panics` says which functions hold such calls; this reads the same calls from the
disassembly and, for each, the `Location` that the compiler hands to it: file, line and column,
and the words of an `expect`. An x86-64 ELF program, not stripped. Paths are cut before the crate's
own `src/`; a `std:` path is the standard library's, reached by code inlined from it.

One line per place: how many calls, the kind, the place, the functions it lies in. The exit code
is 1 where a call was found whose place could not be read, and with TABLE, the text that says what
reaches each place, where the table does not name one of them: a place that is new.
"""
import collections
import re
import struct
import subprocess
import sys

ENDS = re.compile(
    r"^(core::panicking::|std::panicking::|core::option::(expect|unwrap)_failed"
    r"|core::result::unwrap_failed|core::slice::index::|core::str::slice_error_fail"
    r"|core::cell::panic|alloc::alloc::handle_alloc_error|alloc::raw_vec::(handle_error|capacity_overflow)"
    r"|std::process::(abort|exit)|abort$|abort@|std::thread::local::panic_access_error"
    r"|core::slice::(copy_from_slice_impl::len_mismatch_fail|sort::.*panic_on_ord_violation))"
)
# What only reads or keeps the count of panics, which a lock looks at.
KEEPS = re.compile(r"panic_count|::HOOK|set_hook|take_hook|catch_unwind")
# What is handed no place: a refused allocation, a size past the address space, an abort, and a
# panic while another one unwinds, and an order that contradicts itself while it is sorted.
PLACELESS = re.compile(r"handle_alloc_error|raw_vec::|process::abort|^abort$|panic_in_cleanup|panic_on_ord_violation")


class Program:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        if self.data[:4] != b"\x7fELF" or self.data[4] != 2:
            sys.exit("no 64-bit ELF program")
        at, size, count = (struct.unpack_from("<Q", self.data, 32)[0], *struct.unpack_from("<HH", self.data, 54))
        self.loads = []
        for one in range(count):
            kind, _, offset, address, _, in_file, _, _ = struct.unpack_from("<IIQQQQQQ", self.data, at + one * size)
            if kind == 1:
                self.loads.append((address, offset, in_file))
        self.moved = {}
        listed = subprocess.run(["readelf", "-rW", path], capture_output=True, text=True, check=True).stdout
        for line in listed.splitlines():
            found = re.match(r"^([0-9a-f]+)\s+\S+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
            if found:
                self.moved[int(found[1], 16)] = int(found[2], 16)

    def read(self, address, length):
        for start, offset, in_file in self.loads:
            if start <= address and address + length <= start + in_file:
                return self.data[offset + address - start : offset + address - start + length]
        return None

    def words(self, pointer, length):
        if pointer is None or not 0 < length < 400:
            return None
        raw = self.read(pointer, length)
        try:
            return raw.decode() if raw else None
        except UnicodeDecodeError:
            return None

    def place(self, address):
        """The file, line and column of the `Location` at `address`; None where none lies there."""
        raw = self.read(address, 24)
        if raw is None or address not in self.moved:
            return None
        _, length, line, column = struct.unpack("<QQII", raw)
        file = self.words(self.moved[address], length)
        if file is None or not file.endswith(".rs") or not 0 < line < 1 << 20 or not 0 < column < 1 << 12:
            return None
        return file, line, column


def functions(path):
    name, body = None, []
    listing = subprocess.Popen(
        ["objdump", "-d", "-C", "--no-show-raw-insn", path], stdout=subprocess.PIPE, text=True
    )
    for line in listing.stdout:
        head = re.match(r"^[0-9a-f]+ <(.*)>:$", line)
        if head:
            if name:
                yield name, body
            name, body = head[1], []
        elif name and "\t" in line:
            address, _, text = line.partition(":")
            body.append((int(address, 16), text.strip()))
    if name:
        yield name, body


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path, crate, root = sys.argv[1], sys.argv[2], "src/"
    table = open(sys.argv[3]).read() if len(sys.argv) > 3 else None
    program = Program(path)
    points, unread, calls = collections.defaultdict(lambda: [0, set()]), [], 0
    for name, body in functions(path):
        if crate not in name:
            continue
        for index, (address, text) in enumerate(body):
            target = re.match(r"^(?:call|jmp)\s+(?:[0-9a-f]+|\*\S+\s+#\s*[0-9a-f]+)\s+<(.*)>$", text)
            goal = re.sub(r"(\+0x[0-9a-f]+)?(@plt|@.*)?$", "", target[1]) if target else ""
            if not ENDS.match(goal) or KEEPS.search(goal):
                continue
            calls += 1
            kind = re.sub(r"^(core|std|alloc)::(panicking|option|result|slice::index|raw_vec|alloc|str)::", "", goal)
            where = said = None
            for _, before in reversed([] if PLACELESS.search(goal) else body[max(0, index - 14) : index]):
                loaded = re.search(r"^lea\s+.*#\s*([0-9a-f]+)", before)
                if loaded and where is None:
                    where = program.place(int(loaded[1], 16))
            if "expect_failed" in goal or goal == "core::panicking::panic":
                length = next((int(m[1], 16) for _, t in reversed(body[max(0, index - 14) : index])
                               if (m := re.match(r"^mov\s+\$0x([0-9a-f]+),%esi", t))), 0)
                for _, before in reversed(body[max(0, index - 14) : index]):
                    loaded = re.search(r"^lea\s+.*#\s*([0-9a-f]+).*", before)
                    if loaded and ",%rdi" in before.split("#")[0]:
                        said = program.words(int(loaded[1], 16), length)
                        break
            if where is None:
                if PLACELESS.search(goal):
                    place = "(no place is handed over)"
                else:
                    place = "(not read)"
                    unread.append((name, hex(address), goal))
            else:
                file, line, _ = where
                cut = file.find("/library/")
                file = "std:" + file[cut + 9 :] if cut >= 0 else file[file.rfind(root):] if root in file else file
                place = f"{file}:{line}"
            entry = points[(kind + (f' "{said}"' if said else ""), place)]
            entry[0] += 1
            entry[1].add(re.sub(crate + "::", "", name))
    print(f"{calls} calls that panic or end, at {len(points)} places\n")
    for (kind, place), (count, names) in sorted(points.items(), key=lambda one: (one[0][1], one[0][0])):
        shown = sorted(names)
        more = f" and {len(shown) - 3} more" if len(shown) > 3 else ""
        print(f"{count:3} {kind} | {place} | " + "; ".join(one[:90] for one in shown[:3]) + more)
    print(f"\nplaces not read: {len(unread)}")
    for one in unread:
        print("  ", *one)
    named = {place for _, place in points if ":" in place}
    new = sorted(place for place in named if table is not None and not re.search(re.escape(place) + r"\b", table))
    if table is not None:
        print(f"places that the table does not name: {len(new)} of {len(named)}")
        for place in new:
            print("  ", place)
    return 1 if unread or new or not calls else 0


sys.exit(main())
