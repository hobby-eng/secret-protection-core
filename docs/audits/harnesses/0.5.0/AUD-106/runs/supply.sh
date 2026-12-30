#!/usr/bin/env bash
# What the crate is made of and how it builds, from the repository's root or from TREE: known
# advisories, sources and bans for each lockfile, the lockfiles against one another, the crate with
# each feature alone and with the declared minimum toolchain, the public interface against the last
# release on crates.io, the list of the package's files. No network: the advisory database and the
# old release are those of this machine. WORK: where builds lie. DEEP: the workspace's `deep-checks`.
# Exits non-zero when any step fails.
set -uo pipefail
cd "${TREE:-$(git rev-parse --show-toplevel)}" || exit 2
export CARGO_TARGET_DIR=${WORK:?}/target-supply CARGO_NET_OFFLINE=true; bad=0
step() { local name=$1 out; shift; out=$("$@" 2>&1); local code=$?
  echo "== $name: exit $code"; echo "$out" | tail -n "${LINES_KEPT:-3}"; [ $code = 0 ] || bad=$((bad + 1)); }
echo "advisories of $(git -C "$(ls -d "$CARGO_HOME"/advisory-db 2>/dev/null || ls -d "$CARGO_HOME"/advisory-dbs/*/ | tail -n 1)" log -1 --format=%cI)"
for manifest in Cargo.toml fuzz/Cargo.toml wasm/Cargo.toml; do
  lock=$(dirname "$manifest")/Cargo.lock; echo "-- $lock $(sha256sum < "$lock" | cut -c1-16)"
  step "deny $manifest" cargo deny --offline --manifest-path "$manifest" --locked check advisories bans sources
  step "audit $lock" cargo audit --no-fetch --stale --file "$lock"
done
[ -z "${DEEP:-}" ] || step "lockfiles agree" "$DEEP" lockfiles .
step "no feature" cargo check --locked --no-default-features
step "nfkd alone" cargo check --locked --no-default-features --features nfkd
step "fault-injection alone" cargo check --locked --no-default-features --features fault-injection
minimum=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
step "the declared minimum, $minimum" env RUSTUP_TOOLCHAIN="$minimum.0" cargo check --locked --all-features --all-targets
old=$(ls -d "$CARGO_HOME"/registry/src/*/secret-protection-core-"${BASELINE:-0.4.1}" | tail -n 1)
LINES_KEPT=6 step "the interface against ${BASELINE:-0.4.1}" cargo semver-checks check-release --baseline-root "$old" --all-features
echo "== runtime tree"; cargo tree --locked -e normal,build --target all --all-features --prefix depth | cut -c1-80
echo "== licences"; cargo metadata --locked --format-version 1 --all-features | python3 -c "
import json, sys
for p in json.load(sys.stdin)['packages']: print(p['name'], p['version'], p['license'])"
list=$(cargo package --allow-dirty --list 2>/dev/null); echo "== package: $(echo "$list" | wc -l) files"
echo "$list" | grep -v '^src/\|^tests/\|^examples/\|^docs/'
echo "$list" | grep -E '^docs/audits/|(^|/)target/|\.log$|evidence' && { echo "an audit's file or an output in the package"; bad=$((bad + 1)); }
echo "failed steps: $bad"; [ "$bad" = 0 ]
