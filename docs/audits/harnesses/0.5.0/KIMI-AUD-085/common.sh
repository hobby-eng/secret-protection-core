# Environment for KIMI-AUD-085 harness scripts. Source it; do not run it.
set -euo pipefail

# WS_HOME is the parent directory of this repository (the bip_tools workspace root).
WS_HOME=${WS_HOME:-$(cd "$(pwd)/.." && pwd)}
CARGO_HOME=${CARGO_HOME:-$WS_HOME/workingspace/cargo}
RUSTUP_HOME=${RUSTUP_HOME:-$WS_HOME/workingspace/rustup}
export CARGO_HOME RUSTUP_HOME
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$PATH"
export DPRINT_CACHE_DIR=${DPRINT_CACHE_DIR:-$WS_HOME/workingspace/dprint/cache}
export VALGRIND_LIB=${VALGRIND_LIB:-$WS_HOME/workingspace/valgrind/3.26.0/usr/libexec/valgrind}
export VALGRIND_BIN=${VALGRIND_BIN:-$WS_HOME/workingspace/valgrind/3.26.0/usr/bin/valgrind}
export DPRINT_BIN=${DPRINT_BIN:-$WS_HOME/workingspace/dprint/0.67.1/dprint}
export ZIG_DIR=${ZIG_DIR:-$WS_HOME/workingspace/zig/0.17.1}
export DEEP_CHECKS=${DEEP_CHECKS:-$WS_HOME/.github/audits/tools/deep-checks/target/release/deep-checks}

export SNAPSHOT=${SNAPSHOT:-$(pwd)}
export EVIDENCE=${EVIDENCE:-$SNAPSHOT/docs/audits/KIMI-AUD-085-evidence}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export HARNESS_DIR=${HARNESS_DIR:-$HERE}
export WORK_BASE=${WORK_BASE:-$SNAPSHOT/../kimi-aud085-work}
export STATIC_TARGET=${STATIC_TARGET:-$WORK_BASE/target-static}
export TEST_TARGET=${TEST_TARGET:-$WORK_BASE/target-tests}
export FUZZ_TARGET_DIR=${FUZZ_TARGET_DIR:-$WORK_BASE/target-fuzz}
export NIGHTLY=${NIGHTLY:-nightly-2026-12-19}

mkdir -p "$EVIDENCE" "$WORK_BASE"

rec() {
  python3 "$HARNESS_DIR/record.py" --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --min-mem-gb 5.0 "$@"
}
export PATH="$ZIG_DIR:$PATH"

rec_direct() {
  python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" "$@"
}
