"""Compares the reference tables of docs/API.md with the source: signatures, traits, attributes.
Run in the repository: `python3 -I tables.py`."""
import re, sys, pathlib

ROOT = pathlib.Path.cwd()
SRC = ROOT / "src"
guide = (ROOT / "docs/API.md").read_text().split("\n")

def norm(text):
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\(\s+", "(", text)
    text = re.sub(r",?\s*\)", ")", text)
    text = re.sub(r"<\s+", "<", text)
    text = re.sub(r",\s*>", ">", text)
    return text

# --- the source ---------------------------------------------------------------------------------
def strip_tests(lines):
    """Drops `#[cfg(test)]`-gated modules (with whatever other attributes stand beside it)."""
    out, i = [], 0
    while i < len(lines):
        if re.match(r"#\[cfg\((test|all\(test.*)\)\]", lines[i]):
            j = i + 1
            while j < len(lines) and lines[j].startswith("#"):
                j += 1
            if j < len(lines) and re.match(r"(pub(\(.*\))? )?mod \w+ \{", lines[j]):
                while j < len(lines) and lines[j] != "}":
                    j += 1
                i = j + 1
                continue
        out.append((i + 1, lines[i]))
        i += 1
    return out

functions = []     # (owner or None, name, signature, cfgs, file, line)
types = {}         # name -> dict(kind, derives, non_exhaustive, cfgs, file, line)
impls = []         # (trait, type, cfgs, file, line)
modcfg = {}

for path in sorted(SRC.rglob("*.rs")):
    rel = str(path.relative_to(ROOT))
    lines = strip_tests(path.read_text().split("\n"))
    owner, owner_cfg, attrs, depth_owner = None, [], [], False
    i = 0
    while i < len(lines):
        number, line = lines[i]
        indent = len(line) - len(line.lstrip())
        text = line.strip()
        if text.startswith("///") or text.startswith("//"):
            i += 1
            continue
        if text.startswith("#["):
            whole = text
            while whole.count("[") > whole.count("]") and i + 1 < len(lines):
                i += 1
                whole += " " + lines[i][1].strip()
            attrs.append(whole)
            i += 1
            continue
        if indent == 0 and re.match(r"(unsafe )?impl\b", text):
            whole = text
            while "{" not in whole and i + 1 < len(lines):
                i += 1
                whole += " " + lines[i][1].strip()
            head = norm(whole.split("{")[0])
            m = re.match(r"(?:unsafe )?impl(?:<.*?>)? (.*)$", head)
            body = m.group(1) if m else head
            # generic parameters with nested <> are rare: take the shortest that leaves a type
            if " for " in body:
                trait, target = body.split(" for ", 1)
                name = re.match(r"(?:&?'?\w* )?([\w:]+)", target).group(1).split("::")[-1]
                impls.append((trait.strip(), name, list(attrs), rel, number))
                owner = None
                owner_trait = True
            else:
                owner = re.match(r"([\w:]+)", body).group(1).split("::")[-1]
                owner_trait = False
            owner_cfg = [a for a in attrs if "cfg" in a]
            attrs = []
            if whole.rstrip().endswith("}"):
                owner = None
            i += 1
            continue
        if indent == 0 and text == "}":
            owner, owner_cfg = None, []
            attrs = []
            i += 1
            continue
        m = re.match(r"pub (?:const )?(?:unsafe )?(?:extern \"\w+\" )?fn (\w+)", text)
        if m:
            whole = text
            while not re.search(r"[{;]\s*$|\{.*\}\s*$", whole) and i + 1 < len(lines):
                i += 1
                whole += " " + lines[i][1].strip()
            sig = norm(re.sub(r"\s*(\{.*|;)$", "", whole))
            functions.append((owner if indent else None, m.group(1), sig,
                              owner_cfg + [a for a in attrs if "cfg" in a], rel, number))
            attrs = []
            i += 1
            continue
        m = re.match(r"pub (struct|enum|trait|type|const|static) (\w+)", text)
        if m and indent == 0:
            derives = []
            for a in attrs:
                d = re.match(r"#\[derive\((.*)\)\]", a)
                if d:
                    derives += [x.strip().split("::")[-1] for x in d.group(1).split(",") if x.strip()]
            types[m.group(2)] = dict(kind=m.group(1), derives=derives,
                                     non_exhaustive=any("non_exhaustive" in a for a in attrs),
                                     cfgs=[a for a in attrs if "cfg" in a], file=rel, line=number)
        if text:
            attrs = []
        i += 1

# --- the exports --------------------------------------------------------------------------------
lib = (SRC / "lib.rs").read_text()
exports = {}
for m in re.finditer(r"((?:#\[[^\n]*\]\n)*)pub use ([\w:]+)::(\{[^}]*\}|\w+);", lib):
    names = m.group(3).strip("{}")
    for name in re.split(r",\s*", re.sub(r"\s+", " ", names)):
        name = name.strip()
        if name:
            exports[name] = m.group(1).strip().replace("\n", " ")
print("exports:", len(exports))

# --- the guide ----------------------------------------------------------------------------------
section, rows = None, {}
traits = []
for number, line in enumerate(guide, 1):
    m = re.match(r"### (.*)", line) or re.match(r"## (.*)", line)
    if m:
        section = m.group(1)
        continue
    if not line.startswith("|"):
        continue
    cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
    if section and (section == "Crate root calls" or section.endswith(" calls")) and cells and cells[0].startswith("`pub "):
        rows.setdefault(section, []).append((number, norm(cells[0].strip("`")), cells[1]))
    if section == "Standard trait methods" and cells and " · " in cells[0]:
        trait, method = cells[0].split(" · ", 1)
        traits.append((number, trait.strip("`"), method.strip("`"),
                       re.findall(r"`([^`]+)`", cells[1]), cells[2]))

print("sections:", len(rows), "rows:", sum(map(len, rows.values())))

# 1. free functions
root = {re.search(r"fn (\w+)", s).group(1): (n, s, p) for n, s, p in rows["Crate root calls"]}
source_root = {}
for owner, name, sig, cfgs, file, line in functions:
    if owner is None and name in exports and not file.startswith("src/os") and file != "src/fuzzing.rs":
        source_root.setdefault(name, []).append((sig, cfgs, file, line))
print("\n== free functions exported but not in the table:",
      sorted(n for n in exports if n[0].islower() and n not in root and n not in ("fault_injection",)))
print("== rows with no export:", sorted(n for n in root if n not in exports))
for name, (n, s, p) in sorted(root.items()):
    found = source_root.get(name, [])
    if not any(norm(f[0]) == s for f in found):
        print(f"DIFF L{n} {name}\n   guide : {s}\n   source: {[f[0] for f in found]}")
for name, (n, s, p) in sorted(root.items()):
    print("PLATFORM", name, "|", p, "|", exports.get(name), "|", [f[1] for f in source_root.get(name, [])])

# 2. methods
by_owner = {}
for owner, name, sig, cfgs, file, line in functions:
    if owner and not file.startswith("src/os"):
        by_owner.setdefault(owner, []).append((name, sig, cfgs, file, line))
print("\n== methods")
seen_owner = set()
for section, listed in rows.items():
    if section in ("Crate root calls", "`fuzzing` calls", "`fault_injection` calls"):
        continue
    owner = re.match(r"`(\w+)", section).group(1)
    seen_owner.add(owner)
    source = by_owner.get(owner, [])
    names = {s[1] for s in source}
    for n, s, p in listed:
        if s not in names:
            fn = re.search(r"fn (\w+)", s).group(1)
            print(f"DIFF L{n} {owner}::{fn}\n   guide : {s}\n   source: {[x[1] for x in source if x[0] == fn]}")
    listed_names = {re.search(r"fn (\w+)", s).group(1) for _, s, _ in listed}
    for name, sig, cfgs, file, line in source:
        if name not in listed_names:
            print(f"NOT LISTED {owner}::{name} {file}:{line} {cfgs}")
    cf = {tuple(x[2]) for x in source}
    print("SECTION", section, "| platforms", {p for _, _, p in listed}, "| export", exports.get(owner), "| cfgs", cf)
for owner in sorted(by_owner):
    if owner in exports and owner not in seen_owner:
        print("OWNER WITHOUT A SECTION", owner, [x[0] for x in by_owner[owner]])
dup = {}
for name, sig, cfgs, file, line in sum(by_owner.values(), []):
    pass

# 3. fuzzing
print("\n== fuzzing")
fuzz = {name: (sig, cfgs) for owner, name, sig, cfgs, file, line in functions if file == "src/fuzzing.rs" and owner is None}
listed = {re.search(r"fn (\w+)", s).group(1): (n, s, p) for n, s, p in rows["`fuzzing` calls"]}
print("missing in guide:", sorted(set(fuzz) - set(listed)), "missing in source:", sorted(set(listed) - set(fuzz)))
for name, (n, s, p) in listed.items():
    if name in fuzz and fuzz[name][0] != s:
        print("DIFF", n, name, "\n  guide ", s, "\n  source", fuzz[name][0])
    print("FUZZ", name, "|", p, "|", fuzz.get(name, ("", ""))[1])

# 4. traits
print("\n== traits")
implemented = {}
for name, info in types.items():
    if name in exports:
        for d in info["derives"]:
            implemented.setdefault(d, set()).add(name)
for trait, name, attrs, file, line in impls:
    if name in exports and not file.startswith("src/os/") :
        key = trait
        implemented.setdefault(key, set()).add(name)
rows_by_trait = {}
for number, trait, method, names, platforms in traits:
    rows_by_trait.setdefault(trait, []).append((number, method, set(names), platforms))
print("traits in the source:", {k: len(v) for k, v in sorted(implemented.items())})
alias = {"Debug": ["Debug", "fmt::Debug", "std::fmt::Debug"], "Display": ["Display", "fmt::Display"],
         "Error": ["Error", "std::error::Error", "error::Error"], "Clone": ["Clone"], "Default": ["Default"],
         "Hash": ["Hash"], "PartialEq": ["PartialEq"], "io::Read": ["Read", "io::Read", "std::io::Read"],
         "fmt::Write": ["Write", "fmt::Write", "std::fmt::Write"],
         "From<io::Error>": ["From<io::Error>", "From<std::io::Error>"], "GlobalAlloc": ["GlobalAlloc"],
         "AsFd": ["AsFd", "std::os::fd::AsFd"], "AsRawFd": ["AsRawFd", "std::os::fd::AsRawFd"],
         "AsHandle": ["AsHandle", "std::os::windows::io::AsHandle"], "Deref": ["Deref", "std::ops::Deref"],
         "DerefMut": ["DerefMut", "std::ops::DerefMut"]}
for trait, listed_rows in rows_by_trait.items():
    names = set()
    for number, method, some, platforms in listed_rows:
        names |= some
    found = set()
    for a in alias.get(trait, [trait]):
        found |= implemented.get(a, set())
    print(f"{trait}: missing in the guide {sorted(found - names)}; not found in the source {sorted(names - found)}; lines {[r[0] for r in listed_rows]}")
print("unlisted traits:", sorted(set(implemented) - {a for t in rows_by_trait for a in alias.get(t, [t])}))
for number, trait, method, names, platforms in traits:
    print("TRAITROW", number, trait, platforms, "| exports", {exports.get(n) for n in names})

# 5. non_exhaustive
print("\n== non_exhaustive")
line3 = guide[2]
said = set(re.findall(r"`(\w+)`", line3.split("SecretError")[0] and line3[line3.index("`SecretError`"):line3.index("are `#[non_exhaustive]`")]))
real = {n for n, i in types.items() if i["non_exhaustive"] and n in exports}
print("in source, not in the guide:", sorted(real - said), "; in the guide, not in source:", sorted(said - real))
print("types exported:", len([n for n in exports if n in types]))
print("exports that are no type and no function:", sorted(n for n in exports if n not in types and n not in root))
