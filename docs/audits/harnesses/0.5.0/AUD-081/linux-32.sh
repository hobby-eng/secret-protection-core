#!/usr/bin/env bash
# AUD-081: every test program for i686-unknown-linux-gnu, linked by zig, and run here, as the CI job
# linux-32 runs them, in the test profile, which optimizes: an unoptimized build leaves copies of what a
# cleared work captured, as docs/API.md says. Needs cargo-zigbuild and zig on the PATH and the 32-bit C library to run with.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-081/run-command.sh
evidence=${EVIDENCE:-docs/audits/AUD-081-evidence}; failed=0
CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} "$run" linux32-build cargo zigbuild --locked --tests --profile test --target i686-unknown-linux-gnu --message-format=json-render-diagnostics || exit 1
while read -r name program; do
  # Unit tests are run from the repository's root, as cargo does.
  "$run" "linux32-$name" timeout 300 "$program" || failed=$((failed + 1))
  echo "  ok lines $(grep -c '\.\.\. ok' "$evidence/linux32-$name.log"), not checked $(grep -c 'not checked here' "$evidence/linux32-$name.log")"
done < <(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    if line.startswith("{"):
        m = json.loads(line)
        if m.get("executable") and m["profile"]["test"]: print(m["target"]["name"], m["executable"])' "$evidence/linux32-build.log")
echo "failed commands: $failed"
exit "$failed"
