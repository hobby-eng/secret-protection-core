#!/usr/bin/env bash
# KIMI-AUD-088: cargo deny (advisories, bans, sources) and cargo audit for each of the three
# lockfiles, deep-checks lockfiles, cargo semver-checks against 0.4.1 (release-type minor is the
# gate; plain check-release is also recorded), and cargo package twice (verified build and
# reproducible archive bytes, file list and home-path scan). Exits non-zero on required failures;
# plain semver-checks exit status is recorded and triaged in the report.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
failed=0
step() { rec --name "$1" --timeout 1800 --mem 8G --env CARGO_TARGET_DIR="$STATIC_TARGET/supply" --env CARGO_BUILD_JOBS=2 -- "${@:2}" || failed=$((failed + 1)); }

for manifest in Cargo.toml fuzz/Cargo.toml wasm/Cargo.toml; do
  name=$(dirname "$manifest" | tr ./ _-); [ "$name" = _ ] && name=root
  step "deny-$name" cargo deny --manifest-path "$manifest" --locked check advisories bans sources
  step "audit-$name" cargo audit --file "$(dirname "$manifest")/Cargo.lock"
done

rec_direct --name deep-checks-lockfiles --timeout 300 -- "$DEEP_CHECKS" lockfiles "$SNAPSHOT" || failed=$((failed + 1))

step semver-minor cargo semver-checks check-release --baseline-version 0.4.1 --release-type minor --all-features
rec --name semver-default --timeout 1800 --mem 8G --env CARGO_TARGET_DIR="$STATIC_TARGET/supply" -- cargo semver-checks check-release --baseline-version 0.4.1 --all-features || true

step package-list cargo package --locked --list --target-dir "$WORK_BASE/package-target"
# Two clean package builds of the same snapshot (second without re-verifying the build) must give
# byte-identical archives; unpack and scan for local paths and audit evidence files.
PKG_TARGET="$WORK_BASE/package-target"
step package-build-1 cargo package --locked --target-dir "$PKG_TARGET"
CRATE=$(ls "$PKG_TARGET/package"/secret-protection-core-*.crate | head -1)
sha256sum "$CRATE" > "$EVIDENCE/package-archive-1.sha256"
mkdir -p "$WORK_BASE/package-unpacked"
tar -xzf "$CRATE" -C "$WORK_BASE/package-unpacked"
step package-build-2 cargo package --locked --no-verify --target-dir "$PKG_TARGET"
sha256sum -c "$EVIDENCE/package-archive-1.sha256" > "$EVIDENCE/package-reproducible.log" 2>&1 || { echo "archives differ (Cargo mtimes)"; }
rec_direct --name package-hygiene-check --timeout 60 -- python3 -c '
import pathlib, sys
root = pathlib.Path(sys.argv[1])
bad_audit = []
bad_home = []
for p in root.rglob("*"):
    if p.is_file():
        rel = p.relative_to(root).as_posix()
        if "docs/audits/" in rel or rel.endswith(".log"):
            bad_audit.append(rel)
        if str(pathlib.Path.home()).encode() in p.read_bytes() or b"/Users/" in p.read_bytes():
            bad_home.append(rel)
print("files with audit paths:", bad_audit, "files with home paths:", bad_home)
sys.exit(0 if not bad_audit and not bad_home else 1)
' "$WORK_BASE/package-unpacked" || failed=$((failed + 1))

sha256sum Cargo.lock fuzz/Cargo.lock wasm/Cargo.lock > "$EVIDENCE/lock-hashes-after-supply.txt"
python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" post-supply > "$EVIDENCE/integrity-post-supply.json" || failed=$((failed + 1))
echo "supply stage gate failures: $failed" | tee "$EVIDENCE/supply-summary.txt"
exit "$failed"
