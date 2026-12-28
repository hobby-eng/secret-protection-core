"""Produce a table indexed by scalar value from the local Unicode 16.0.0 data."""
import hashlib
from pathlib import Path
import sys
from unicodedata import category, unidata_version

assert unidata_version == "16.0.0"
ucd = Path(sys.argv[1])
bits = bytearray(category(chr(i)) in {"Cc", "Cf", "Zl", "Zp"} for i in range(0x110000))
for name, prop in [("DerivedCoreProperties", "Default_Ignorable_Code_Point"),
                   ("PropList", "Noncharacter_Code_Point")]:
    raw = (ucd / (name + ".txt")).read_bytes()
    assert raw.startswith(f"# {name}-16.0.0.txt".encode())
    print(name, hashlib.sha256(raw).hexdigest())
    matches = 0
    for line in raw.decode().splitlines():
        fields = line.partition("#")[0].strip().split(";")
        if len(fields) < 2 or fields[1].strip() != prop:
            continue
        span = fields[0].strip().split("..")
        for i in range(int(span[0], 16), int(span[-1], 16) + 1):
            bits[i] = 1
        matches += 1
    assert matches
Path(sys.argv[2]).write_bytes(bits)
print("Unicode reference", sum(bits), hashlib.sha256(bits).hexdigest())
