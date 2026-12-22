"""AUD-071: every Rust-like name the guides write in backticks must exist in the sources.

Reads README.md, SECURITY.md, CHANGELOG.md and docs/*.md, takes each backticked token that looks
like a Rust item (`Type::item`, `Type::Variant`, `function_name`, `CONSTANT`), and looks for each of
its path segments as a whole identifier in src/, tests/, examples/, fuzz/ and wasm/. Prints the
names it cannot find, with where they are written; exits 1 when there is any. A name found is not a
name whose meaning is right: this only finds names that no longer exist.
"""
import pathlib, re, subprocess, sys

root = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
docs = ["README.md", "SECURITY.md", "CHANGELOG.md"] + sorted(
    str(p.relative_to(root)) for p in (root / "docs").glob("*.md"))
sources = subprocess.check_output(
    ["git", "ls-files", "src", "tests", "examples", "fuzz", "wasm", "build.rs", "Cargo.toml"],
    cwd=root, text=True).split()
words = set()
for name in sources:
    text = (root / name).read_text(encoding="utf-8", errors="replace")
    words.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text))

token = re.compile(r"`([^`\n]+)`")
rusty = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*(?:\(\))?$")
missing = {}
for doc in docs:
    for number, line in enumerate((root / doc).read_text(encoding="utf-8").splitlines(), 1):
        for item in token.findall(line):
            item = item.strip()
            if not rusty.match(item):
                continue
            segments = item.removesuffix("()").split("::")
            # A single plain word is only a Rust name when it has an underscore or is CamelCase.
            if len(segments) == 1 and "_" not in segments[0] and not re.match(r"^[A-Z][a-z]+[A-Z]", segments[0]):
                continue
            absent = [s for s in segments if s not in words]
            if absent:
                missing.setdefault(item, []).append(f"{doc}:{number}")
for item, places in sorted(missing.items()):
    print(f"{item}\t{len(places)}\t{', '.join(places[:4])}")
print(f"{len(missing)} names not found", file=sys.stderr)
sys.exit(1 if missing else 0)
