"""Run each unit-test child explicitly once with the same marker as its parent."""
import os
from pathlib import Path
import re
import subprocess
import sys

binary = Path(sys.argv[1])
env = dict(os.environ)
listing = subprocess.run([binary, "--list", "--ignored"], text=True, check=True,
                         stdout=subprocess.PIPE, timeout=30).stdout
names = sorted(re.findall(r"^(.*): test$", listing, re.M))
if len(names) != 9:
    raise ValueError(f"Expected nine Linux unit-test children, saw {names}")
for name in names:
    print(name, flush=True)
    marker = "SECRET_PROTECTION_CORE_KEPT_ALONE" if name.startswith("os::kept::") else "SPC_TEST_ALONE"
    result = subprocess.run([binary, name, "--exact", "--ignored", "--test-threads=1",
                             "--nocapture"], env={**env, marker: "1"}, check=True, text=True, timeout=75,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, flush=True)
    if "test result: ok. 1 passed" not in result.stdout:
        raise RuntimeError(f"{name} did not report a pass")
print("All nine Linux child tests ran once.")
