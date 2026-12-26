#!/usr/bin/env bash
# Clean end-to-end rerun of this audit's checks on a fresh checkout of the reviewed commit.
# Requires fresh EVIDENCE and WORK_BASE directories (record.py never overwrites receipts).
# Runs V2 ordinary stages sequentially (with set +e orchestrator), then the selected V3 extras
# (with NORMALIZATION_TEST_FILE pointing to pinned Unicode 18.0.0 NormalizationTest.txt), then Kani.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e

bash "$HERE/run-v2.sh"
v2rc=$?
echo "run-v2.sh exit code: $v2rc"

v3rc=0
if [ ! -f "$EVIDENCE/v3-extras-ran.stamp" ]; then
  bash "$HERE/v3-extras.sh"
  v3rc=$?
  touch "$EVIDENCE/v3-extras-ran.stamp"
fi
echo "v3-extras.sh exit code: $v3rc"

bash "$HERE/run-kani.sh"
kanirc=$?
echo "run-kani.sh exit code: $kanirc"

printf 'run-all.sh finished: run-v2=%s v3-extras=%s kani=%s\n' "$v2rc" "$v3rc" "$kanirc" > "$EVIDENCE/run-all-result.txt"
[ "$v2rc" = 0 ] && [ "$v3rc" = 0 ] && [ "$kanirc" = 0 ]
