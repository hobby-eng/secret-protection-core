#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
profile=$1
root="$CARGO_TARGET_DIR/$profile"
case "$2" in
    build)
        paths=(-L "dependency=$root/deps")
        for dir in "$root"/build/*/*/out; do
            if [[ -d "$dir" ]]; then paths+=(-L "dependency=$dir"); fi
        done
        flags=(-C opt-level=2)
        if [[ "$profile" == release ]]; then flags=(-C opt-level=3 -C panic=abort -C lto); fi
        rustc --edition=2024 -Dwarnings "${flags[@]}" "${paths[@]}" \
            --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
            "$here/cases.rs" -o "$root/aud093-cases"
        sha256sum "$root/aud093-cases" ;;
    detached|text|mode|control|beside|taken)
        python3 -IB - "$root" "$2" <<'PY'
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
name = sys.argv[2]
with tempfile.TemporaryDirectory(dir=root) as folder:
    job = subprocess.run([root / "aud093-cases", name], cwd=folder,
                         start_new_session=name == "detached",
                         umask=0o200 if name == "mode" else 0o022, timeout=15)
sys.exit(job.returncode if job.returncode >= 0 else 128 - job.returncode)
PY
        ;;
    *) exit 2 ;;
esac
