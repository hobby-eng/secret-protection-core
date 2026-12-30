"""texts.py [COVERAGE]: the texts of release 0.5.0 (2026-12-30) held against what they speak of. Run it from the
root of the repository at the commit to check. COVERAGE is the folder the measurement was kept in (coverage.json of
cargo-llvm-cov, tests.log of cargo test); without it only what the repository itself can tell is checked.

 1. docs/COVERAGE.md: the hash and count of the measured files, computed anew by the rule the document gives; with
    COVERAGE every row of its table, its totals and its counts of tests, and the sentence of README.md.
 2. Every link of README.md, SECURITY.md, CHANGELOG.md and docs/*.md that leads into the repository: the file is
    there, and so is the heading or anchor.
 3. The dates: the changelog begins with 0.5.0 (2026-12-30), the guide names that release, and no text calls a
    call "not released yet" or describes the release before as the current one.
Exit 1 where one does not hold."""
import glob, hashlib, json, os, re, sys

wrong = 0


def check(holds, what):
    global wrong
    wrong += not holds
    print(("holds   " if holds else "WRONG   ") + what)


def read(path):
    return open(path, encoding="utf-8").read()


# 1. The coverage.
names = sorted((os.path.relpath(path) for folder in ("src", "tests") for path in
                glob.glob(f"{folder}/**/*.rs", recursive=True)), key=str.encode)
names = sorted(names + ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"], key=str.encode)
manifest = "".join(f"{hashlib.sha256(open(name, 'rb').read()).hexdigest()}  {name}\n" for name in names)
digest = hashlib.sha256(manifest.encode()).hexdigest()
document, readme = read("docs/COVERAGE.md"), read("README.md")
check(f"`{digest}` ({len(names)} files)" in document, f"docs/COVERAGE.md names the measured source: {digest}, {len(names)} files")
if len(sys.argv) > 1:
    data = json.load(open(sys.argv[1] + "/coverage.json"))["data"][0]
    log = read(sys.argv[1] + "/tests.log")
    table = {name: tuple(rest) for name, *rest in
             re.findall(r"^\| `(src/[^`]+)`\s*\|\s*(\d+) \|\s*(\d+) \|\s*([\d.]+)% \|$", document, re.M)}
    measured = {}
    for one in data["files"]:
        lines = one["summary"]["lines"]
        measured["src/" + one["filename"].split("/src/", 1)[1]] = (
            str(lines["covered"]), str(lines["count"]), f"{100 * lines['covered'] / lines['count']:.2f}")
    check(table == measured, f"every row of the table, {len(table)} files, is the measurement's")
    total, regions, functions = (data["totals"][kind] for kind in ("lines", "regions", "functions"))
    share = lambda one: f"{100 * one['covered'] / one['count']:.2f}%"
    check(sum(int(row[0]) for row in table.values()) == total["covered"] and
          sum(int(row[1]) for row in table.values()) == total["count"], "the rows add up to the total")
    check(f"**{share(total)}** ({total['covered']:,} of {total['count']:,} measured source lines), {share(regions)} of "
          f"the regions and {share(functions)} of the functions" in document,
          f"the totals: {share(total)} ({total['covered']:,} of {total['count']:,}), {share(regions)}, {share(functions)}")
    # The passed tests of each test program: the summary line of cargo's harness, else the lines of the crate's own.
    passed, at = {}, None
    for line in log.splitlines():
        if start := re.match(r"\s+(?:Running (?:unittests )?(\S+)|(Doc-tests))", line):
            at = start.group(1) or start.group(2)
            passed[at] = [0, None]
        elif re.match(r"test .* \.\.\. ok", line):
            passed[at][0] += 1
        elif result := re.match(r"test result: (\w+)\. (\d+) passed; (\d+) failed", line):
            passed[at][1] = int(result.group(2))
            wrong += result.group(1) != "ok" or result.group(3) != "0"
    counted = {name: result if result is not None else lines for name, (lines, result) in passed.items()}
    saving = sum(counted.get(f"tests/{name}.rs", 0) for name in ("cleanup_beside_saves", "drive_taken_out", "network_folder", "open_volume"))
    want = (f"All {sum(counted.values())} checks that ran passed ({counted['src/lib.rs']} unit tests, "
            f"{counted['tests/api_description.rs']} checks of the API guide, {counted['tests/isolation/main.rs']} isolation checks, "
            f"{counted['tests/secret_memory.rs']} secret-memory checks, {counted['tests/worker.rs']} worker checks, "
            f"{saving} checks of saving and {counted['Doc-tests']} documentation tests)")
    check(want in document, want)
    failed = re.findall(r"(?m)^test .* \.\.\. (?!ok|ignored).*$|^test result: (?!ok).*$|^error.*$", log)
    check(not failed and None not in passed, f"the log of the tests holds no failure {failed or ''}")
    want = (f"on 2026-12-30 ran {sum(counted.values())} checks on Linux x86-64 and covered **{share(total)}** of the measured "
            f"source lines ({total['covered']:,} of {total['count']:,})")
    check(want in readme, "README.md: " + want)

# 2. The links.
texts = ["README.md", "SECURITY.md", "CHANGELOG.md", *sorted(glob.glob("docs/*.md"))]


def anchors(path):
    """The anchors GitHub gives the headings of a text, and those it sets itself."""
    found, seen, fenced = set(re.findall(r'<a (?:id|name)="([^"]+)"', read(path))), {}, False
    for line in read(path).splitlines():
        fenced ^= line.lstrip().startswith("```")
        if not fenced and (heading := re.match(r"#{1,6}\s+(.*?)\s*#*$", line)):
            text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1))
            slug = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")
            found.add(slug if slug not in seen else f"{slug}-{seen[slug]}")
            seen[slug] = seen.get(slug, 0) + 1
    return found


links = broken = 0
for text in texts:
    for target in re.findall(r"\]\(([^)\s]+)\)", re.sub(r"(?ms)^\s*```.*?^\s*```", "", read(text))):
        if re.match(r"[a-z]+:", target):
            continue
        links += 1
        path, _, anchor = target.partition("#")
        path = os.path.normpath(os.path.join(os.path.dirname(text), path)) if path else text
        if not os.path.exists(path) or anchor and path.endswith(".md") and anchor not in anchors(path):
            broken += 1
            print(f"  {text}: {target} leads nowhere")
check(links > 0 and not broken, f"{links} links inside the repository lead somewhere, {broken} do not")

# 3. The dates.
changelog, guide = read("CHANGELOG.md"), read("docs/API.md")
check(re.findall(r"^## (.*)$", changelog, re.M)[:3] == ["0.5.0 (2026-12-30)", "0.5.0 (2026-12-26)", "0.5.0 (2026-12-22)"],
      "the changelog begins with the three releases of 0.5.0, the newest first")
check("version 0.5.0 as released on 2026-12-30" in guide, "the guide describes the release of 2026-12-30")
check(f'version = "0.5.0"' in read("Cargo.toml"), "Cargo.toml has the version")
for text in texts:
    for number, line in enumerate(read(text).splitlines(), 1):
        for old in re.finditer(r"(?i)not released yet|unreleased|as released on 2026-12-2\d|(?:source|release)[^.|]{0,40} on 2026-12-26|516 checks|93\.65%", line):
            around = line[max(0, old.start() - 60):old.end() + 60]
            # README.md tells in general how a change without a release is listed.
            general = text == "README.md" and "can hold changes that no release has yet" in line
            if not general:
                check(False, f"{text}:{number} speaks of the state before: ...{around}...")
check(True, f"looked through {len(texts)} texts for the state before")
print("exit", int(bool(wrong)))
sys.exit(bool(wrong))
