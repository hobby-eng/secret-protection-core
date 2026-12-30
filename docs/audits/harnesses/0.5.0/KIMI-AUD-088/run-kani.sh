#!/usr/bin/env bash
# KIMI-AUD-088: bounded Kani proofs on public equal_bytes using a scratch copy outside SNAPSHOT.
# Environment: HARNESS_DIR, SNAPSHOT, EVIDENCE, WORK_BASE, CARGO_HOME, RUSTUP_HOME.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
export KANI_HOME=${KANI_HOME:-$WS_HOME/workingspace/kani}
export PATH="$CARGO_HOME/bin:$PATH"

KDIR="$WORK_BASE/kani-scratch"
python3 - "$KDIR" "$HERE/kani" "$SNAPSHOT" <<'PY'
import pathlib, shutil, sys
dst, src, snap = (pathlib.Path(x).resolve() for x in sys.argv[1:4])
assert dst.name == "kani-scratch" and dst.parent.name == "kimi-aud088-work", (dst, snap)
if dst.exists():
    shutil.rmtree(dst)
shutil.copytree(src, dst)
m = dst / "Cargo.toml"
m.write_text(m.read_text().replace('path = "../../../../../.."', f'path = "{snap.as_posix()}"'))
print("prepared kani scratch crate at", dst)
PY
if [ $? -ne 0 ]; then exit 1; fi

rec --name kani-equal-bytes --cwd "$KDIR" --timeout 900 --mem 8G --min-mem-gb 2.5 --env KANI_HOME="$KANI_HOME" --env CARGO_BUILD_JOBS=2 --env CARGO_NET_OFFLINE=true -- \
  cargo kani --manifest-path "$KDIR/Cargo.toml"
code=$?
echo "kani cargo exit: $code" | tee "$EVIDENCE/kani-summary.txt"
exit "$code"
