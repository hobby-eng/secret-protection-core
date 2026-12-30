"""strip.py OLD NEW: a second look at what tokens.rs says, by a small lexer of its own. It takes the comments
out of each .rs file below the two folders, line and block comments, doc comments too, nested ones as Rust
nests them, and leaves strings, raw strings, byte and C strings and characters as they are. What stays, with
runs of white space as one space, must be the same on both sides. Exit 1 where it is not."""
import os, re, sys

RAW = re.compile(r'(?:b|c)?r(#*)"')
CHAR = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'")


def without_comments(text):
    out, at, comments = [], 0, 0
    word = False  # whether the character before belongs to a name, so that r" in for" is none
    while at < len(text):
        rest = text[at:at + 2]
        if rest == "//":
            at = text.find("\n", at)
            at = len(text) if at < 0 else at
            comments += 1
        elif rest == "/*":
            depth, at = 1, at + 2
            while depth:
                step = text[at:at + 2]
                assert step, "a comment without an end"
                depth += (step == "/*") - (step == "*/")
                at += 2 if step in ("/*", "*/") else 1
            comments += 1
            out.append(" ")
        elif not word and (raw := RAW.match(text, at)):
            end = text.index('"' + raw.group(1), raw.end()) + 1 + len(raw.group(1))
            out.append(text[at:end])
            at = end
        elif text[at] == '"':
            end = at + 1
            while text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[at:end + 1])
            at = end + 1
        elif (char := CHAR.match(text, at)) and not (word and text[at] != "'"):
            out.append(char.group())
            at = char.end()
        else:
            out.append(" " if text[at].isspace() else text[at])
            word = text[at].isalnum() or text[at] == "_"
            at += 1
            continue
        word = False
    return re.sub(r" +", " ", "".join(out)).strip(), comments


def sources(root):
    found = {}
    for at, _, files in os.walk(root):
        for name in files:
            if name.endswith(".rs"):
                path = os.path.join(at, name)
                found[os.path.relpath(path, root)] = open(path, encoding="utf-8").read()
    return found


old, new = map(sources, sys.argv[1:3])
wrong = old.keys() ^ new.keys()
other = kept = 0
for name in sorted(old.keys() & new.keys()):
    (one, _), (two, _) = without_comments(old[name]), without_comments(new[name])
    kept += len(one)
    other += old[name] != new[name]
    if one != two:
        wrong.add(name)
        print("THE CODE DIFFERS:", name)
print(f"{len(old)} files, {other} with other bytes, {kept} characters without comments, {len(wrong)} that differ")
sys.exit(bool(wrong) or not old)
