"""CORE-15: lines of code of every Rust file (no blank line, no line of comment alone, no test module
of a source file), and whether a file over 800 has its written exception. Fails where one has none."""
import re, subprocess, sys
LIMIT = 800
def code(text, tests):
    lines, out, i = text.split("\n"), 0, 0
    while i < len(lines):
        line = lines[i]; bare = line.strip()
        if not tests and re.match(r"#\[cfg\((all\()?test\b", line):
            j = i + 1
            # Past further attributes, also those over several lines, to the item.
            while not re.match(r"(pub(\([a-z]+\))? )?(mod|fn|use|static|const|impl|struct|enum|thread_local)\b", lines[j]) and j < len(lines) - 1: j += 1
            if re.match(r"(pub(\([a-z]+\))? )?mod \w+ \{", lines[j]):
                while lines[j] != "}": j += 1
                i = j + 1; continue
        if bare.startswith("/*"):
            while "*/" not in lines[i]: i += 1
        elif bare and not bare.startswith("//"): out += 1
        i += 1
    return out
if __name__ == "__main__":
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.rs"], capture_output=True, text=True).stdout.split()
    bad = 0
    for n, f in sorted(((code(open(f).read(), f.startswith("tests/")), f) for f in files if not f.startswith("docs/audits/")), reverse=True):
        if n <= LIMIT: break
        long = open(f).read().split("\n")[0].startswith("// long:")
        bad += not long; print(n, f, "exception written" if long else "NO EXCEPTION")
    print("over", LIMIT, "without an exception:", bad); sys.exit(1 if bad else 0)
