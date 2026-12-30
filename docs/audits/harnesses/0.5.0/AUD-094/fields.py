"""Read the missing-field result before the fixture builds further cases from its input."""
from pathlib import Path
import os
import subprocess
import tempfile

original = Path("tests/api_description.rs").read_text()
name = "a_field_is_looked_for_beside_its_own_variant"
begin = original.index("    assert_eq!(missing(whole),", original.index("fn " + name + "("))
end = original.index("\n}", begin)
observations = r'''
    for form in ["Late { at, why }", "Late { why, .. }", "Late { why: at, .. }", "Late { why: b'}', at }", "Late { why: b'a', at }"] {
        let current = whole.replace("Late { at, why }", form);
        println!("{form} missing {:?}", missing(&current));
    }'''
source = original[:begin] + observations + original[end:]
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as scratch:
    exe = str(Path(scratch) / "fields")
    subprocess.run(["rustc", "--test", "--edition=2024", "-o", exe, "-"],
                   input=source, text=True, check=True,
                   env=dict(os.environ, CARGO_MANIFEST_DIR=str(Path.cwd())))
    subprocess.run([exe, "--exact", name, "--nocapture"], timeout=10, check=True)
