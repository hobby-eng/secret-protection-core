"""AUD-082: takes every Rust example of README.md and the guides into scratch crates, one program each.
guide-examples.py REPOSITORY FOLDER. FOLDER/all gets the examples, FOLDER/fuzzing those that name the module
`fuzzing`, which the crate has under `--cfg fuzzing` alone. An example that is a test goes among the tests of
its crate, as a program would leave it out; any other without `fn main` is given an empty one."""
import pathlib
import re
import shutil
import sys

repository, folder = (pathlib.Path(p).resolve() for p in sys.argv[1:3])
count = {"all": 0, "fuzzing": 0}
for kind in count:
    shutil.rmtree(folder / kind, ignore_errors=True)
    (folder / kind / "src/bin").mkdir(parents=True)
    (folder / kind / "tests").mkdir()
    (folder / kind / "Cargo.toml").write_text(
        f'[package]\nname = "guide-examples-{kind}"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n'
        f'[dependencies]\nsecret-protection-core = {{ path = "{repository}", '
        'features = ["nfkd", "fault-injection"] }\n\n[workspace]\n'
    )
    shutil.copy(repository / "Cargo.lock", folder / kind / "Cargo.lock")
for name in ("README.md", "docs/API.md", "docs/TECHNICAL.md"):
    text = (repository / name).read_text()
    for block in re.finditer(r"^```rust[^\n]*\n(.*?)^```", text, re.M | re.S):
        line = text[: block.start()].count("\n") + 1
        body = block[1]
        kind = "fuzzing" if re.search(r"\bfuzzing\b", body) else "all"
        place = "tests" if re.search(r"^#\[test\]$", body, re.M) else "src/bin"
        if place == "src/bin" and not re.search(r"^(pub )?fn main\b", body, re.M):
            body = "#![allow(dead_code)]\n" + body + "\nfn main() {}\n"
        (folder / kind / place / f"{pathlib.Path(name).stem.lower()}_{line}.rs").write_text(body)
        count[kind] += 1
print(count["all"], "examples and", count["fuzzing"], "for a fuzz build")
sys.exit(0 in count.values())
