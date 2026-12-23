#!/usr/bin/env bash
# AUD-075: the package as crates.io would get it, made twice from a clean checkout of the audited
# commit: it builds from its own files alone (cargo's verification), both archives are the same byte
# for byte, and it holds no audit record and no path of this machine. The checkout lies in the
# workspace's tmp/spc-aud075/package and is removed at the end. Exits non-zero when any of it fails.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$PWD/docs/audits/harnesses/0.5.0/AUD-075
export EVIDENCE=$PWD/${EVIDENCE:-docs/audits/AUD-075-evidence} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
commit=${COMMIT:-f80b51f5e5b9a6c83a5829c771ada18e0c815b63}
source=$PWD
clean=$PWD/../tmp/spc-aud075/package
rm -rf "$clean"
git clone --quiet --no-local "$source" "$clean" && git -C "$clean" checkout --quiet "$commit" || exit 1
cd "$clean" || exit 1
failed=0
"$here/run-command.sh" package-verified cargo package --locked || failed=$((failed + 1))
crate=$(ls target/package/*.crate)
first=$(sha256sum < "$crate")
rm "$crate"
"$here/run-command.sh" package-again cargo package --locked --no-verify || failed=$((failed + 1))
second=$(sha256sum < "$crate")
echo "commit $(git rev-parse HEAD); $(basename "$crate"), $(stat -c %s "$crate") bytes"
echo "first  $first"; echo "second $second"
[ "$first" = "$second" ] || { echo "the two archives differ"; failed=$((failed + 1)); }
tar -tzf "$crate" | sort > "$EVIDENCE/package-files.txt"
echo "files: $(wc -l < "$EVIDENCE/package-files.txt")"
grep -E 'docs/audits/|/target/|\.log$|evidence' "$EVIDENCE/package-files.txt" && failed=$((failed + 1))
mkdir unpacked && tar -xzf "$crate" -C unpacked
grep -rIl "$HOME" unpacked && { echo "a path of this machine"; failed=$((failed + 1)); }
cd "$source" && rm -rf "$clean"
echo "failed checks: $failed"
exit "$failed"
