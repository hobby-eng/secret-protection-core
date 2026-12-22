"""AUD-071: every relative link of every tracked Markdown file leads to a file that exists, and
every #anchor to a heading or an explicit <a id> there, by GitHub's anchor rules. External links
are listed with their count, not fetched. Exits 1 when a relative link or an anchor is broken."""
import pathlib, re, subprocess, sys, unicodedata

root = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
files = subprocess.check_output(["git", "ls-files", "*.md"], cwd=root, text=True).split()


def slug(heading):
    text = re.sub(r"<[^>]+>", "", heading).strip().lower()
    text = re.sub(r"[`*_]", lambda m: "_" if m.group() == "_" else "", text)
    text = "".join(c for c in text if c.isalnum() or c in " -_" or unicodedata.category(c).startswith("L"))
    return text.replace(" ", "-")


anchors = {}
def anchors_of(path):
    if path not in anchors:
        found, seen = set(), {}
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"```.*?```", "", text, flags=re.S)
        for match in re.finditer(r"^#{1,6} +(.+?) *#*$", text, re.M):
            base = slug(match.group(1))
            count = seen.get(base, 0)
            found.add(base if count == 0 else f"{base}-{count}")
            seen[base] = count + 1
        found.update(re.findall(r"<a id=\"([^\"]+)\"", text))
        anchors[path] = found
    return anchors[path]


link = re.compile(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
broken, external, checked = [], 0, 0
for name in files:
    path = root / name
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    for target in link.findall(text):
        if re.match(r"^[a-z]+:", target):
            external += 1
            continue
        checked += 1
        file_part, _, anchor = target.partition("#")
        dest = (path.parent / file_part).resolve() if file_part else path
        if not dest.exists():
            broken.append(f"{name}: {target} (no file)")
            continue
        if anchor and dest.suffix == ".md" and anchor not in anchors_of(dest):
            broken.append(f"{name}: {target} (no anchor)")
for line in broken:
    print(line)
print(f"{checked} relative links checked, {len(broken)} broken, {external} external not fetched")
sys.exit(1 if broken else 0)
