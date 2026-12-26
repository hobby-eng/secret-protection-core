#!/usr/bin/env python3
"""Check AGENTS.md placement rule for production unsafe code in src/.

Allowed outside src/os.rs and src/os/:
- src/protect/folder.rs (its directory calls)
- src/channels.rs: inside `unsafe fn close_inherited` body
- src/window.rs: inside `unsafe fn exclude_from_capture` body
- src/stack.rs: work/result Slot handover inside `with_cleared_stack_steps` body
- src/protect/text.rs: `from_utf8_unchecked` in the text SecretText reads
Every other non-test `unsafe` token (code outside comments/strings and outside items preceded by a
cfg attribute mentioning test) outside src/os* is a violation. SAFETY comment presence on unsafe
blocks is separately enforced by Clippy's undocumented_unsafe_blocks gate with -D warnings.

Usage: check_unsafe_placement.py SNAPSHOT OUT_JSON
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from core15 import mask_source  # noqa: E402


def brace_end(masked, open_idx):
    depth = 0
    for i in range(open_idx, len(masked)):
        if masked[i] == "{":
            depth += 1
        elif masked[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced braces in masked source")


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def non_test_mask_spans(text, masked):
    """Line ranges belonging to non-test code (excludes items preceded by cfg attr containing test)."""
    spans = []
    # Find all cfg attributes and their item span
    attr_re = re.compile(r"#\s*\[\s*cfg(?:_attr)?\s*\((.*?)\]\s*", re.S)
    skip_ranges = []
    for m in re.finditer(r"#\s*\[", masked):
        # read to matching ']' accounting nested []
        d = 0
        j = m.end() - 1
        while j < len(masked):
            if masked[j] == "[":
                d += 1
            elif masked[j] == "]":
                d -= 1
                if d == 0:
                    break
            j += 1
        attr_text = masked[m.start():j + 1]
        if re.search(r"\btest\b", attr_text) and not attr_text.lstrip().startswith("#[cfg_attr"):
            k = j + 1
            while k < len(masked) and masked[k].isspace():
                k += 1
            # skip other attributes between cfg(test) and item
            while masked[k:k + 2] == "#[" or masked[k:k + 3] == "#![":
                dd = 0
                while k < len(masked):
                    if masked[k] == "[":
                        dd += 1
                    elif masked[k] == "]":
                        dd -= 1
                        if dd == 0:
                            k += 1
                            break
                    k += 1
                while k < len(masked) and masked[k].isspace():
                    k += 1
            # find end of item: next '{' or ';' at nesting 0 of parens/generics
            p = k
            par = 0
            while p < len(masked):
                ch = masked[p]
                if ch == "(":
                    par += 1
                elif ch == ")":
                    par -= 1
                elif ch == "{" and par == 0:
                    end = brace_end(masked, p)
                    skip_ranges.append((m.start(), end + 1))
                    break
                elif ch == ";" and par == 0:
                    skip_ranges.append((m.start(), p + 1))
                    break
                p += 1
    return skip_ranges


def in_ranges(pos, ranges):
    for a, b in ranges:
        if a <= pos < b:
            return True
    return False


def fn_span(masked, fn_name, start_search=0):
    m = re.search(rf"\bfn\s+{re.escape(fn_name)}\b", masked[start_search:])
    if not m:
        raise ValueError(f"fn {fn_name} not found")
    fpos = start_search + m.start()
    # include preceding attribute lines if contiguous (skip for span purposes: body braces suffice)
    brace = masked.index("{", fpos)
    end = brace_end(masked, brace)
    line_start = masked.rfind("\n", 0, fpos) + 1
    return line_start, end + 1


def main():
    snap = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])
    violations = []
    allowed_hits = []
    total_non_os_non_test_unsafe = 0

    for path in sorted((snap / "src").rglob("*.rs")):
        rel = path.relative_to(snap).as_posix()
        text = path.read_text()
        masked = mask_source(text)
        skips = non_test_mask_spans(text, masked)

        if rel in ("src/os.rs",) or rel.startswith("src/os/"):
            continue

        named_spans = []
        if rel == "src/channels.rs":
            named_spans = fn_span(masked, "close_inherited")
        elif rel == "src/window.rs":
            named_spans = fn_span(masked, "exclude_from_capture")
        elif rel == "src/stack.rs":
            named_spans = fn_span(masked, "with_cleared_stack_steps")

        for m in re.finditer(r"\bunsafe\b", masked):
            pos = m.start()
            if in_ranges(pos, skips):
                continue
            line_no = line_of(text, pos)
            line_text = text.splitlines()[line_no - 1].strip()
            total_non_os_non_test_unsafe += 1
            ok = False
            if rel == "src/protect/folder.rs":
                ok = True
            elif rel in ("src/channels.rs", "src/window.rs", "src/stack.rs") and isinstance(named_spans, tuple) and named_spans and named_spans[0] <= pos <= named_spans[1]:
                ok = True
            elif rel == "src/protect/text.rs" and "from_utf8_unchecked" in line_text:
                ok = True
            entry = {"path": rel, "line": line_no, "text": line_text}
            if ok:
                allowed_hits.append(entry)
            else:
                violations.append(entry)

    result = {
        "ok": not violations,
        "nonTestUnsafeTokensOutsideOsModules": total_non_os_non_test_unsafe,
        "allowedHitsCount": len(allowed_hits),
        "allowedHits": allowed_hits,
        "violations": violations,
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"unsafe placement outside src/os*: tokens={total_non_os_non_test_unsafe} allowed={len(allowed_hits)} violations={len(violations)}")
    for v in violations:
        print("  VIOLATION:", v)
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
