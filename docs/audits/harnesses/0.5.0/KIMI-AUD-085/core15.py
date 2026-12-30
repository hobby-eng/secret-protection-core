"""Measures CORE-15 code lines per Rust file (excluding comments, blanks and #[cfg(test)] modules).

Usage: python3 core15.py SNAPSHOT OUT_JSON
Prints files over 800 non-test code lines and writes the full measurement table.
"""
import json
import pathlib
import re
import sys

CHAR_RE = re.compile(r"'(?:\\.|[^'\\\n])'|'\\u\{[0-9a-fA-F_]+\}'")
RAW_START = re.compile(r'(?:b|c)?r(#+)?"')


def mask_source(text):
    """Replaces comment and string interiors with spaces, preserving newlines and code tokens."""
    n = len(text)
    chars = list(text)
    i = 0
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                chars[k] = " "
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            for k in range(i, j):
                if chars[k] != "\n":
                    chars[k] = " "
            i = j
            continue
        m = RAW_START.match(text[i:])
        if m:
            hashes = m.group(1) or ""
            closer = '"' + hashes
            end = text.find(closer, i + m.end())
            end = n if end == -1 else end + len(closer)
            for k in range(i, end):
                if chars[k] != "\n":
                    chars[k] = " "
            chars[i] = "s"
            # Mark every line that contains part of a multi-line literal as non-blank code.
            for ln_start in [k + 1 for k in range(i, end) if text[k] == "\n"]:
                chars[ln_start] = "s"
            i = end
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 2
                else:
                    j += 1
            j = min(j + 1, n)
            for k in range(i, j):
                if chars[k] != "\n":
                    chars[k] = " "
            chars[i] = '"'
            for k in range(i, j):
                if text[k] == "\n" and k + 1 < j:
                    chars[k + 1] = "s"
            i = j
            continue
        if c == "'":
            m2 = CHAR_RE.match(text[i:])
            if m2:
                j = i + m2.end()
                for k in range(i, j):
                    if chars[k] != "\n":
                        chars[k] = "c"
                i = j
                continue
        i += 1
    return "".join(chars)


def find_matching_brace(masked, open_idx):
    depth = 0
    for j in range(open_idx, len(masked)):
        ch = masked[j]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return j
    return -1


def measure(path):
    text = path.read_text()
    masked = mask_source(text)
    exclude_lines = set()
    pattern = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    attr = re.compile(r"\s*#\s*\[[^\]]*\]")
    mod_re = re.compile(r"\s+(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pattern.finditer(masked):
        pos = m.end()
        while True:
            am = attr.match(masked, pos)
            if am:
                pos = am.end()
            else:
                break
        mm = mod_re.match(masked, pos)
        if mm:
            open_idx = mm.end() - 1
            close_idx = find_matching_brace(masked, open_idx)
            if close_idx != -1:
                start_line = text.count("\n", 0, m.start()) + 1
                end_line = text.count("\n", 0, close_idx) + 1
                exclude_lines.update(range(start_line, end_line + 1))
    non_test_lines = 0
    total_code_lines = 0
    for idx, line in enumerate(masked.split("\n"), start=1):
        if line.strip():
            total_code_lines += 1
            if idx not in exclude_lines:
                non_test_lines += 1
    first_lines = "\n".join(text.splitlines()[:5])
    header_exception = ("long:" in first_lines) or ("CORE-15" in first_lines)
    has_test_cfg_modules = bool(exclude_lines)
    return non_test_lines, total_code_lines, header_exception, has_test_cfg_modules


def main():
    snap = pathlib.Path(sys.argv[1])
    rows = []
    for sub in ("src", "tests", "fuzz/fuzz_targets", "wasm/src", "examples"):
        base = snap / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.rs")):
            nt, tot, hexp, hmod = measure(p)
            rows.append(
                {
                    "path": p.relative_to(snap).as_posix(),
                    "nonTestCodeLines": nt,
                    "totalCodeLines": tot,
                    "headerException": hexp,
                    "hasCfgTestModule": hmod,
                    "over800NonTest": nt > 800 and not hexp,
                    "over800Total": tot > 800 and not hexp,
                }
            )
    pathlib.Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")
    print("src files over 800 non-test code lines without header exception:")
    for r in rows:
        if r["path"].startswith("src/") and r["over800NonTest"]:
            print(f"  {r['path']}: {r['nonTestCodeLines']} non-test / {r['totalCodeLines']} total")
    print("test/other files over 800 total code lines without header exception:")
    for r in rows:
        if not r["path"].startswith("src/") and r["over800Total"]:
            print(f"  {r['path']}: {r['nonTestCodeLines']} non-test / {r['totalCodeLines']} total")
    violations = sum(1 for r in rows if (r["path"].startswith("src/") and r["over800NonTest"]) or (not r["path"].startswith("src/") and r["over800Total"]))
    sys.exit(1 if violations else 0)


if __name__ == "__main__":
    main()
