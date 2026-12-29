"""Searches every state that the cleanup of what a save left can get into, on the library as it is and
on copies of it with one fault each. Exit 0 where the library passes every search and each fault is
found; 1 as long as AUD-098-API002 is open, which the searches `within` find in the library itself.
Usage, from the root of the repository: WORK=<new folder on a disk> python3 -B search.py [0 1 2],
the numbers for some of the three groups alone. The searches themselves run in TMPDIR, else /tmp:
seconds where that lies in memory, many minutes on a disk."""
import concurrent.futures as cf, os, re, shutil, subprocess, sys, tempfile

HERE, WORK = os.path.dirname(os.path.abspath(__file__)), os.path.abspath(os.environ["WORK"])
LEFT, REMOVAL, FILES = "src/os/files/place/left.rs", "src/os/files/removal.rs", "src/files.rs"
KEPT = "        self.first_gone.set(true);\n        self.second_gone.set(true);\n"
LOOK = "        Err(error) if not_found(&error) => Ok(Unstaged::NotFound),\n        Err(error) => Err(error),\n    }\n}\n"
GONE = "            return made_in.holds_no_more(path).map(|()| true);"
STAGED = {
    "the library": [],
    "a confirmation outlives the name's return": [(REMOVAL, "            found_again();\n", "            let _ = found_again;\n")],
    "one confirmation for both names": [(LEFT, "            self.holder.not_refused()?;\n", "")],
    "a refusal is not asked for": [(LEFT, "return self.holder.unfound();", "return self.holder.confirmed();")],
    "nor one of the private folder": [(LEFT, "self.place.unfound().map(|()| true)", "self.place.confirmed().map(|()| true)")],
    "confirmed before the flush": [(LEFT, "        self.confirm(first, second)?;\n", KEPT + "        self.confirm(first, second)?;\n")],
    "no confirmation is kept": [(LEFT, KEPT, "")],
    "that of the second name is not kept": [(LEFT, KEPT, "        self.first_gone.set(true);\n")],
    "nor where the first name's is missing": [(LEFT, "self.second_gone.set(second == Entry::Removed);", "self.second_gone.set(false);")],
    "an empty listing counts as removed": [(REMOVAL, LOOK, LOOK.replace(
        "        Err(error) => Err(error),\n",
        "        Err(_) if entries(holder).is_ok_and(|held| held.is_empty()) => Ok(Unstaged::Removed),\n        Err(error) => Err(error),\n"))],
}
EMPTY = {
    "the library": [],
    "gone where its path finds nothing": [(FILES, GONE, "            return Ok(true);")],
    "gone where the folder it was made in shows nothing": [(FILES, GONE, "            return made_in.lost(path).map(|()| true);")],
    "a removal is not flushed": [(FILES, "        .and_then(|()| found_in.lost(path));", "        .map(drop);")],
}
# What the search of the empty leftovers asks of the library's own tests.
HOOKS = [
    ("src/os.rs", "    MOUNT, Mount, Put, REFUSES_AFTER,", "    before_each_flush, knows_a_refusal, MOUNT, Mount, Put, REFUSES_AFTER,"),
    ("src/os/files.rs", "#[cfg(unix)]\nmod place;\n", """#[cfg(all(unix, test))]
pub(crate) fn before_each_flush(happens: Option<Box<dyn Fn(&std::fs::File)>>) {
    mount::BEFORE_FLUSH.set(happens);
}
#[cfg(all(unix, test))]
pub(crate) fn knows_a_refusal(folder: &Parent) -> bool {
    removal::knows_a_refusal(folder)
}
#[cfg(unix)]
mod place;
"""),
    (REMOVAL, "/// The name that `path` ends in.\n", """#[cfg(test)]
pub(super) fn knows_a_refusal(folder: &Parent) -> bool {
    folder.is_refused()
}

/// The name that `path` ends in.
"""),
]
# The search's file, the module it goes into, the number of its tests, the faults.
SEARCHES = [
    ("staged_states.rs", "src/os/files/place.rs", "mod left;\n", "place::model::between::", 9, STAGED),
    ("staged_states.rs", "src/os/files/place.rs", "mod left;\n", "place::model::meanwhile::", 4, {"the library": []}),
    ("empty_states.rs", "src/files.rs", "mod filling;\n", "files::model::", 4, EMPTY),
]

def run(job):
    at, (file, parent, after, tests, count, _), name, changes = job
    copy = f"{WORK}/{at}/copy"
    shutil.copytree(".", copy, ignore=lambda folder, held: [n for n in held if n in ("target", ".git", "docs")])
    module = f"{copy}/{parent[:-3]}/model.rs"
    os.makedirs(os.path.dirname(module), exist_ok=True)
    shutil.copy(f"{HERE}/{file}", module)
    for path, old, new in [(parent, after, "#[cfg(test)]\nmod model;\n" + after), *(HOOKS if file.startswith("empty") else []), *changes]:
        text = open(f"{copy}/{path}").read()
        assert text.count(old) == 1, f"{name}: {path} does not hold once what the fault changes"
        open(f"{copy}/{path}", "w").write(text.replace(old, new))
    with tempfile.TemporaryDirectory(prefix="aud098-") as folder:
        env = dict(os.environ, CARGO_TARGET_DIR=f"{WORK}/{at}/target", CARGO_BUILD_JOBS="2", CARGO_PROFILE_TEST_DEBUG="0", TMPDIR=folder)
        out = subprocess.run(["cargo", "test", "--locked", "--lib", "--", tests, "--nocapture", "--test-threads=2"],
                             cwd=copy, env=env, capture_output=True, text=True, timeout=900)
    told = [line for line in out.stdout.splitlines() if re.search(r": \d+ states, \d+ cleanups, ", line)]
    shutil.rmtree(f"{WORK}/{at}", ignore_errors=True)
    if len(told) != count:
        return name, None, [out.stderr[-600:]]
    said = sorted(set(re.findall(r"^  (\w.*)$", out.stdout, re.M)))
    return name, bool(said), [line[line.rfind("... ") + 4:] if "... " in line else line for line in told] + ["! " + line for line in said]

if __name__ == "__main__":
    only = sys.argv[1:] or ["0", "1", "2"]
    jobs = [(f"{n}-{at}", s, name, changes) for n, s in enumerate(SEARCHES) if str(n) in only for at, (name, changes) in enumerate(s[-1].items())]
    bad = 0
    with cf.ThreadPoolExecutor(int(os.environ.get("AT_ONCE", "3"))) as pool:
        for name, found, lines in pool.map(run, jobs):
            bad += found is None or found == (name == "the library")
            print(f"== {name}: {'not searched' if found is None else 'faults found' if found else 'nothing wrong'}")
            print("".join(f"   {line}\n" for line in lines), end="", flush=True)
    sys.exit(1 if bad else 0)
