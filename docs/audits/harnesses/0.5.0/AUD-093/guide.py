"""Check whether a method body or a field was really checked, using in-memory controls."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

if not __debug__:
    raise RuntimeError("Assertions must be active")
root = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
env = dict(os.environ, CARGO_MANIFEST_DIR=str(Path.cwd()))


def invoke(command, body=None):
    job = subprocess.run(command, env=env, input=body, text=True, capture_output=True, timeout=75)
    print(job.returncode, (job.stdout + job.stderr)[:550], flush=True)
    return job


with tempfile.TemporaryDirectory(dir=root) as out:
    source = Path("tests/api_description.rs").read_text()
    fixture = "Failed::Late { at, why }"
    assert source.count(fixture) == 1
    for text, expected in [(fixture, 0), ("Failed::Late { why, .. }", 101),
                           ("Failed::Late { why: at, .. }", 101)]:
        print(text)
        exe = str(Path(out) / "fields")
        build = invoke(["rustc", "--edition=2024", "--test", "-o", exe, "-"],
                       source.replace(fixture, text))
        assert build.returncode == 0
        code = invoke([exe, "--exact", "a_field_is_looked_for_beside_its_own_variant"]).returncode
        if code != expected:
            print("Missing field accepted", text)
        else:
            print("Expected verdict", code)

    fence = chr(96) * 3
    blocks = re.findall("^" + fence + r"rust\n(.*?)\n" + fence, Path("docs/API.md").read_text(),
                        re.M | re.S)
    example, = [s for s in blocks if "#[test]" in s and "fault_injection" in s]
    assert example.count("let mut secret =") == 1
    bad = example.replace("let mut secret =", "let _: u32 = false;\n    let mut secret =")
    subprocess.run(["cargo", "rustc", "--lib", "--locked", "--features", "fault-injection"], check=True)
    paths = [root / "deps", *root.glob("build/*/*/out")]
    deps = [arg for p in paths for arg in ("-L", "dependency=" + str(p))]
    for flags in [["--crate-type", "lib"], ["--test"]]:
        for body in [example, bad]:
            print(flags, "original" if body == example else "type mismatch")
            check = invoke(["rustc", "--edition=2024", *flags, "--crate-name", "example",
                            "--emit=metadata", "--out-dir", out, *deps, "--extern",
                            "secret_protection_core=" + str(root / "libsecret_protection_core.rlib"),
                            "-"], body)
            if body == example:
                assert check.returncode == 0
            elif flags == ["--test"]:
                assert check.returncode != 0 and "E0308" in check.stderr
            elif check.returncode == 0:
                print("The library build accepted the bad test body.")
