#!/usr/bin/env bash
# AUD-082: the package as crates.io would get it, made twice from the files of the audited tree alone:
# it builds from its own files (cargo's verification), both archives are the same byte for byte, and
# it holds no audit record and no path of this machine. TREE names the tree or commit, HEAD by
# default. The files are laid out in the workspace's tmp/spc-aud082/package, outside a repository, and
# removed at the end. Exits non-zero when any of it fails.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$PWD/docs/audits/harnesses/0.5.0/AUD-082
export EVIDENCE=$PWD/${EVIDENCE:-docs/audits/AUD-082-evidence} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
tree=$(git rev-parse "${TREE:-HEAD}^{tree}") || exit 1
source=$PWD
clean=$PWD/../tmp/spc-aud082/package
rm -rf "$clean"; mkdir -p "$clean"
git archive "$tree" | tar -x -C "$clean" || exit 1
# A repository of its own, as run-command.sh and cargo look for one.
git -C "$clean" init --quiet && git -C "$clean" add --all &&
  GIT_AUTHOR_DATE='2026-12-25T00:00:00Z' GIT_COMMITTER_DATE='2026-12-25T00:00:00Z' git -C "$clean" \
    -c user.name=audit -c user.email=audit@invalid -c commit.gpgsign=false commit --quiet --message "The audited tree" || exit 1
cd "$clean" || exit 1
failed=0
"$here/run-command.sh" package-verified cargo package --locked || failed=$((failed + 1))
crate=$(ls target/package/*.crate)
first=$(sha256sum < "$crate")
rm "$crate"
"$here/run-command.sh" package-again cargo package --locked --no-verify || failed=$((failed + 1))
second=$(sha256sum < "$crate")
echo "tree $(git rev-parse "HEAD^{tree}"), wanted $tree; $(basename "$crate"), $(stat -c %s "$crate") bytes"
[ "$(git rev-parse "HEAD^{tree}")" = "$tree" ] || failed=$((failed + 1))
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
