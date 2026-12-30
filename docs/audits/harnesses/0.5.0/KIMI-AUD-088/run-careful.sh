#!/usr/bin/env bash
# KIMI-AUD-088: cargo-careful (0.4.10, installed via receipt install-cargo-careful into isolated root)
# rebuilding std from source with CAREFUL_FLAGS (-Cdebug-assertions=on, -Zextra-const-ub-checks,
# -Zstrict-init-checks, --cfg careful) and running pure data/encoding lib unit tests.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e

CAREFUL_ROOT="$WORK_BASE/cargo-careful-root"
export PATH="$CAREFUL_ROOT/bin:$HOME/.local/bin:$CARGO_HOME/bin:$PATH"
export RUSTUP_TOOLCHAIN="$NIGHTLY"

rec --name careful-lib-tests --timeout 2400 --mem 8G --min-mem-gb 2.5 \
  --env CARGO_TARGET_DIR="$WORK_BASE/target-careful" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 \
  --env RUSTUP_TOOLCHAIN="$NIGHTLY" --env CARGO_HOME="$CARGO_HOME" --env RUSTUP_HOME="$RUSTUP_HOME" \
  --env PATH="$PATH" -- \
  cargo careful test --locked --all-features --lib -- compare:: display:: input:: memory:: swap:: --test-threads=2
careful_status=$?

rec_direct --name careful-verify --timeout 120 -- python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(errors="replace")
results = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed", text)
passed = sum(int(r[0]) for r in results)
failed = sum(int(r[1]) for r in results)
rebuilt = bool(re.search(r"Compiling (core|std) v", text)) or ("careful" in text and "--sysroot" in text)
print(f"careful passed={passed} failed={failed} std_rebuilt_from_src={str(rebuilt).lower()} cargo_exit={sys.argv[2]}")
sys.exit(0 if results and passed > 0 and failed == 0 and rebuilt and sys.argv[2] == "0" else 1)
' "$EVIDENCE/careful-lib-tests.log" "$careful_status"
care_verify_failed=$?
echo "careful cargo exit: $careful_status; verify failure: $care_verify_failed (cargo-careful 0.4.10 CAREFUL_FLAGS on rebuilt std sysroot)" | tee "$EVIDENCE/careful-summary.txt"
[ "$careful_status" = 0 ] && [ "$care_verify_failed" = 0 ]
