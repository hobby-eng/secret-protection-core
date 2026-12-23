"""Compile published Rust examples, without executing the examples or changing their source."""
from pathlib import Path
import json
import subprocess
import sys
import re

def main():
    mode, records = sys.argv[1:]
    libraries = []
    search = set()
    for line in Path(records).read_text().splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        search.update(Path(f).parent for f in row.get("filenames", []))
        if row.get("target", {}).get("name") == "secret_protection_core":
            libraries += [Path(p) for p in row.get("filenames", []) if p.endswith(".rlib")]
    assert len(libraries) == 1
    lib = libraries[0]
    args = ["rustc", "--edition", "2024", "--extern", "secret_protection_core="+str(lib)]
    for path in sorted(search):
        args.extend(["-L", "dependency="+str(path)])
    if mode in ("readonly", "events"):
        release = lib.parent.name == "release"
        if release:
            args.extend(["-Cpanic=abort", "-Copt-level=3"])
        suffix = "-release" if release else ""
        subprocess.run([*args, str(Path(__file__).with_name(mode+".rs")),
                        "-o", "target/aud077-"+mode+suffix], check=True)
        return
    if mode == "contracts":
        subprocess.run([*args, "--test", str(Path(__file__).with_name("contracts.rs")),
                        "-o", "target/aud077-contracts"], check=True)
        return
    failed = 0
    count = 0
    for file in ("README.md", "docs/API.md", "docs/TECHNICAL.md"):
        text = Path(file).read_text()
        for match in re.finditer(r"^\x60{3}rust\n(.*?)^\x60{3}", text, re.M | re.S):
            source = match.group(1)
            variant = ("fuzz" if "{fuzzing," in source else
                       "feature" if "fault_injection" in source else "default")
            if mode != variant:
                continue
            kind = ["--test"] if "#[test]" in source else ["--crate-type", "bin" if "fn main(" in source else "lib"]
            line = text[:match.start()].count("\n")+1
            check = subprocess.run([*args, *kind, "--emit", "metadata", "-o", "target/aud077-guide.rmeta", "-"],
                                   input=source, text=True)
            print(file, line, mode, check.returncode, flush=True)
            failed += int(check.returncode != 0)
            count += 1
    print("examples", count, "failed", failed)
    if failed or not count:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
