#!/usr/bin/env bash
# AUD-081: advisories, bans and sources for each lockfile (cargo deny, with no deny.toml in the
# repository), cargo audit for each, the API against the published 0.4.1 (cargo semver-checks),
# and the package's file list against the repository. One record per command (run-command.sh).
# PART=lists runs all but the comparison of the API, PART=api that alone.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-081/run-command.sh
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
evidence=${EVIDENCE:-docs/audits/AUD-081-evidence}
failed=0
step() { "$run" "$@" || failed=$((failed + 1)); }
if [ "${PART:-all}" != api ]; then
for manifest in Cargo.toml fuzz/Cargo.toml wasm/Cargo.toml; do
  name=$(dirname "$manifest" | tr ./ _-); [ "$name" = _ ] && name=root
  step "deny-$name" cargo deny --manifest-path "$manifest" --locked check advisories bans sources
  step "audit-$name" cargo audit --file "$(dirname "$manifest")/Cargo.lock"
done
# The audited tree was not committed yet, which Cargo refuses unless told.
step package-list cargo package --locked --list --allow-dirty
git ls-files > "$evidence/tracked-files.txt"
fi
if [ "${PART:-all}" != lists ]; then
# As Cargo counts the step from 0.4.1 to 0.5.0, which may break; then as if it might not, which
# names what programs built for 0.4 could notice and is read, not enforced.
step semver-checks cargo semver-checks check-release --baseline-version 0.4.1 --all-features
"$run" semver-as-minor cargo semver-checks check-release --baseline-version 0.4.1 --release-type minor --all-features
fi
echo "failed commands: $failed"
exit "$failed"
