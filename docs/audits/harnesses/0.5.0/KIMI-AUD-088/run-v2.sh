#!/usr/bin/env bash
# Runs the KIMI-AUD-088 V2 stages sequentially so heavy jobs never compete for this laptop's RAM
# or thermal budget. Every stage's scripts run each Cargo command under run-capped and continue
# past individual check failures, so all planned checks are attempted. Snapshot integrity is
# checked after every stage. Exits non-zero if any stage exited non-zero.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e

printf 'stage\texit_code\tstarted_utc\tended_utc\n' > "$EVIDENCE/v2-stage-status.tsv"
overall=0
for stage in static fuzz-campaign tests supply miri asan; do
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  bash "$HERE/$stage.sh"
  code=$?
  end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '%s\t%d\t%s\t%s\n' "$stage" "$code" "$start" "$end" >> "$EVIDENCE/v2-stage-status.tsv"
  python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" "after-$stage" > "$EVIDENCE/integrity-after-$stage.json" || overall=1
  [ "$code" = 0 ] || overall=1
  echo "stage $stage finished with exit $code"
done
echo "V2 pipeline overall failure flag: $overall" | tee "$EVIDENCE/v2-pipeline-result.txt"
exit "$overall"
