"""Compile the cleanup client against the exact library in a Cargo JSON build stream."""
import json
from pathlib import Path
import subprocess
import sys


def compile_client(records):
    folders = set()
    candidates = []
    for line in Path(records).read_text().splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        for name in item.get("filenames", []):
            folders.add(str(Path(name).parent))
            if item.get("target", {}).get("name") == "secret_protection_core" and name.endswith(".rlib"):
                candidates.append(name)
    library, = candidates
    args = ["rustc", "--edition=2024", "--extern", "secret_protection_core=" + library]
    for folder in sorted(folders):
        args.extend(["-L", "dependency=" + folder])
    source = Path(__file__).with_name("cleanup_client.rs")
    subprocess.run([*args, str(source), "-o", "target/kimi-aud079-cleanup-client"], check=True)


if __name__ == "__main__":
    compile_client(sys.argv[1])
