"""Check the call signatures and module links in the guides at 83e6c12."""

import re
from pathlib import Path

ROOT = Path.cwd()

PUBLIC = re.compile(
    r"(?m)^( *)((?:pub )(?:(?:unsafe|const|async) )*fn (\w+)[^;{}]*)(?=[{;])"
)
BLOCK = re.compile(r"^(?:impl(?:<.*?>)?|(?:pub )?mod) (\w+)(?:<.*?>)? \{$")
MODULES = {
    "src/fuzzing.rs": "fuzzing",
    "src/fault_injection.rs": "fault_injection",
}
FOLDER = {
    "channel", "create", "fill", "is_private", "path", "remove", "still_new"
}


def normalized(signature):
    for prefix in ("crate::", "super::", "std::process::"):
        signature = signature.replace(prefix, "")
    compact = "".join(signature.replace(r"\|", "|").split())
    return re.sub(r",(?=[)>])", "", compact)


def guide_rows():
    guide = (ROOT / "docs/API.md").read_text(encoding="utf-8")
    section = guide.split("## Call signatures\n")[1]
    calls = section.split("## Standard trait methods")[0]
    rows = {}
    for line in calls.splitlines():
        if line.startswith("### "):
            owner = line[4:].split(" calls")[0].strip("`").split("<")[0]
        if line.startswith("| `pub ") and "fn " in line:
            signature = line.split("`")[1]
            key = owner, re.search(r"fn (\w+)", signature)[1]
            assert key not in rows, key
            rows[key] = normalized(signature)
    return rows


def declarations(files):
    found = {}
    for path in files:
        source = (ROOT / path).read_text(encoding="utf-8")
        for match in PUBLIC.finditer(source):
            owner = MODULES.get(path, "Crate root")
            spaces, signature, name = match.groups()
            if spaces:
                prefix = source[:match.start()].splitlines()
                starts = ("impl", "pub mod ", "mod ")
                start = next(
                    row for row in reversed(prefix) if row.startswith(starts)
                )
                owner = BLOCK.fullmatch(start)[1]
            key = owner, name
            found.setdefault(key, []).append((path, normalized(signature)))
    return found


def check_modules(files):
    guide = (ROOT / "docs/TECHNICAL.md").read_text(encoding="utf-8")
    suffix = guide.split("\n## Source modules\n", 1)[1]
    table = suffix.split("\n## ", 1)[0]
    expected = set(files) - {"src/lib.rs", "src/os/unix/test_support.rs"}
    for path in expected:
        assert f"](../{path})" in table, path
    # The suffix includes the next section.
    link = "](../src/compare.rs)"
    moved = table.replace(link, "](moved)") + "\n## Example\n[Module" + link
    assert link in moved and link not in moved.split("\n## ", 1)[0]
    print(f"{len(expected)} module links in the table.")
    print("The suffix check accepts a link in a later section.")


def main():
    if not __debug__:
        raise SystemExit("Run without Python optimization to keep assertions.")
    paths = (ROOT / "src").rglob("*.rs")
    files = sorted(path.relative_to(ROOT).as_posix() for path in paths)
    expected = guide_rows()
    found = declarations(files)
    assert found.keys() == expected.keys(), found.keys() ^ expected.keys()
    for key, sites in found.items():
        assert all(sig == expected[key] for path, sig in sites), key
        if key[0] == "WritableFolder" and key[1] in FOLDER:
            assert sorted(path for path, sig in sites) == [
                "src/protect/folder.rs",
                "src/protect/windows_folder.rs",
            ], key
        else:
            assert len(sites) == 1, key
    count = sum(map(len, found.values()))
    print(f"{len(expected)} signatures match {count} declarations.")
    check_modules(files)


if __name__ == "__main__":
    main()
