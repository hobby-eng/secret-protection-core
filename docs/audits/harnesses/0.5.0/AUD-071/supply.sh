#!/usr/bin/env bash
# AUD-071: advisories, bans and sources for each lockfile (cargo deny, with no deny.toml in the
# repository), cargo audit for each, the API against the published 0.4.1 (cargo semver-checks),
# and the package's file list against the repository. One record per command (run-command.sh).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-071/run-command.sh
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
failed=0
step() { "$run" "$@" || failed=$((failed + 1)); }
for manifest in Cargo.toml fuzz/Cargo.toml wasm/Cargo.toml; do
  name=$(dirname "$manifest" | tr ./ _-); [ "$name" = _ ] && name=root
  step "deny-$name" cargo deny --manifest-path "$manifest" --locked check advisories bans sources
  step "audit-$name" cargo audit --file "$(dirname "$manifest")/Cargo.lock"
done
step semver-checks cargo semver-checks check-release --baseline-version 0.4.1 --release-type minor --all-features
step package-list cargo package --locked --list
git ls-files > docs/audits/AUD-071-evidence/tracked-files.txt
echo "failed commands: $failed"
exit "$failed"
