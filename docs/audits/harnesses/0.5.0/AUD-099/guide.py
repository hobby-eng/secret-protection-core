"""Whether the check that docs/API.md names every public item takes a name that no reader sees, or
passes over an item, and whether CI's search finds a call that drains the terminal, for AUD-099-BLD001
and BLD002. WORK: a new folder on a disk. Usage: python3 -B guide.py [ROOT], the repository around this
file unless told otherwise. It works on a copy. Exit 0 where nothing is passed over."""
import os, re, shutil, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(sys.argv[1]) if len(sys.argv) > 1 else os.path.realpath(f"{here}/../../../../..")
COPY = tempfile.mkdtemp(prefix="guide-", dir=os.environ["WORK"])
for name in ("src", "docs", "tests", "examples", "Cargo.toml", "Cargo.lock", "README.md", "CHANGELOG.md", "rust-toolchain.toml"):
    source = f"{ROOT}/{name}"
    if os.path.isdir(source): shutil.copytree(source, f"{COPY}/{name}", ignore=shutil.ignore_patterns("audits"))
    else: shutil.copy(source, COPY)
os.environ |= {"CARGO_TARGET_DIR": f"{COPY}/target", "CARGO_NET_OFFLINE": "true"}
said = subprocess.run(["cargo", "test", "--test", "api_description", "--no-run"], cwd=COPY, stderr=subprocess.PIPE, text=True)
PROGRAM = f"{COPY}/" + re.search(r"Executable .*\((.*)\)", said.stderr)[1].removeprefix(f"{COPY}/") if said.returncode == 0 else sys.exit(said.stderr)

def passes(texts):
    """Whether the check passes with these texts put at the end of these files."""
    kept = {name: open(f"{COPY}/{name}").read() for name in texts}
    for name, text in texts.items(): open(f"{COPY}/{name}", "w").write(kept[name] + "\n" + text + "\n")
    run = subprocess.run([PROGRAM, "every_public_item"], cwd=COPY, capture_output=True, text=True, timeout=100)
    for name, text in kept.items(): open(f"{COPY}/{name}", "w").write(text)
    return run.returncode == 0

NEW = {"src/swap.rs": "/// Made up.\npub fn made_up_call() {}"}; IN = "`made_up_call`"; bad = 0
def judge(name, texts, wanted):
    global bad
    got = passes(texts); bad += got != wanted
    print(f"{'WRONG' if got != wanted else 'right'}: {name}: the check {'passes' if got else 'fails'}", flush=True)

judge("nothing changed", {"src/swap.rs": "// nothing"}, True)
judge("an item that the guide does not name", NEW, False)
judge("the same, named in the guide", NEW | {"docs/API.md": f"It is {IN}."}, True)
for name, text in {"in a comment over two lines": f"<!-- a\nb --> {IN}", "in a comment of a list item": f"- <!-- a --> {IN}",
                   "in indented code of a nested list": f"- -      {IN}", "in a cell beyond the head of its table": f"| a |\n| --- |\n| b | {IN} |",
                   "in code whose fence a mixed mark does not end": f"```text\na\n```~\n{IN}\n```\n\n```text\nb\n```"}.items():
    judge(f"named {name} alone", NEW | {"docs/API.md": text}, False)
TYPES = "macro_rules! made_up { ($($n:ident)*) => { $(pub struct $n;)* }; }\n"
for name, text in {"a macro that calls the one that makes types": TYPES + "macro_rules! outer { ($n:ident) => { made_up! { $n } }; }\nouter! { MadeUp }",
                   "a macro that makes two types a line": "macro_rules! made_up { ($a:ident $b:ident) => { /// A.\npub struct $a; /// B.\npub struct $b; }; }\nmade_up! { Secret MadeUp }",
                   "a macro and another of its name in the tests": TYPES + "made_up! { MadeUp }\n#[cfg(test)]\nmod made_up_tests { macro_rules! made_up { ($n:ident) => {}; } made_up! { a } }"}.items():
    judge(f"a type from {name}", {"src/swap.rs": text}, False)

steps = open(f"{ROOT}/.github/workflows/ci.yml").read()
search = re.search(r"\n( *)if (grep -rn\S*E [^\n]*(?:\n[^\n]*?)*?); then exit 1; fi", steps[steps.index("Check that no terminal change waits"):])[2]
open(f"{COPY}/src/made_up.rs", "w").write("use libc::{\n    TCSAFLUSH,\n    tcsetattr,\n};\nfn made_up() { let _ = (TCSAFLUSH, tcsetattr as usize); }\n")
found = "made_up.rs" in subprocess.run(["bash", "-c", search], cwd=COPY, capture_output=True, text=True).stdout; bad += not found
print(f"{'right' if found else 'WRONG'}: CI's search {'finds' if found else 'misses'} a call imported over several lines")
shutil.rmtree(COPY); sys.exit(1 if bad else 0)
