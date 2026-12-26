#!/usr/bin/env bash
# Orchestrates the stages after fuzz-campaign for this audit run, with set +e so that a failing
# stage never stops later stages from running and recording receipts. Waits for fuzz-resume.sh
# (started by the external resume watcher after fuzz-campaign's fuzz-build admission timeout) to
# finish, then runs tests, supply, miri, asan (plus TSan and -Z careful) and v3-extras sequentially.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e

for _ in $(seq 1 720); do
  if [ -f "$EVIDENCE/fuzz-resume-decision.txt" ] && grep -qE 'already complete and clean|fuzz-resume.sh exit' "$EVIDENCE/fuzz-resume-decision.txt"; then
    break
  fi
  sleep 10
done
if [ ! -f "$EVIDENCE/fuzz-resume-decision.txt" ] || ! grep -qE 'already complete and clean|fuzz-resume.sh exit' "$EVIDENCE/fuzz-resume-decision.txt"; then
  echo "fuzz-resume completion was not observed within 2 hours; aborting orchestrator" >&2
  exit 75
fi
# Let any background wrapper of fuzz-resume exit cleanly.
sleep 5

overall=0
for stage in tests supply miri asan; do
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  bash "$HERE/$stage.sh"
  code=$?
  end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '%s\t%d\t%s\t%s\n' "$stage" "$code" "$start" "$end" >> "$EVIDENCE/v2-stage-status.tsv"
  python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" "after-$stage" > "$EVIDENCE/integrity-after-$stage.json" || overall=1
  [ "$code" = 0 ] || overall=1
  echo "stage $stage finished with exit $code"
done
printf 'V2 pipeline remaining-stages overall failure flag: %d\n' "$overall" > "$EVIDENCE/v2-pipeline-result.txt"

start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
bash "$HERE/v3-extras.sh"
v3code=$?
end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf 'v3-extras\t%d\t%s\t%s\n' "$v3code" "$start" "$end" >> "$EVIDENCE/v2-stage-status.tsv"
printf 'all orchestrated V2 and selected V3 stages finished (v2 overall flag %d, v3 exit %d)\n' "$overall" "$v3code" > "$EVIDENCE/all-stages-done.txt"
exit "$((overall != 0 || v3code != 0))"
