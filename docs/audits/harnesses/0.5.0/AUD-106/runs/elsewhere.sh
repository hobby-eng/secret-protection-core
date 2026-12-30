#!/usr/bin/env bash
# The tests where they do not usually run, on Linux x86-64: the release profile with the default
# features; the files' tests with the temporary folder on a drive (a machine's /tmp is often memory,
# which numbers files otherwise); the library's own tests as Android shows files (as_android.c).
# TREE: the source. WORK: where builds lie, on a drive. PART: release, drive or android alone, all of
# them by default. Exits non-zero where a test fails, a program runs none, or the stand-in changes
# nothing.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); TREE=$(cd "${TREE:-$(git rev-parse --show-toplevel)}" && pwd)
O=${WORK:?}/elsewhere; mkdir -p "$O/tmp"; O=$(cd "$O" && pwd); cd "$TREE" || exit 2
export CARGO_TARGET_DIR=$O/target; bad=0
programs() { sed -nE "s/^ *Executable .*\((.*)\)$/\1/p" "$1"; }
ran() { # NAME LOG CODE
  local ok; ok=$(grep -caE '^test .* ok($|,)' "$2")
  echo "$1: exit $3, $ok ok, $(grep -aE '^test result' "$2" | cut -d';' -f1-3)"
  grep -aE '^test .*FAILED|panicked at' "$2" | sort -u | head -n 5
  [ "$3" = 0 ] && [ "$ok" -gt 0 ] || bad=$((bad + 1))
}
asked() { [ "${PART:-$1}" = "$1" ]; }
kind=$(stat -f -c %T "$O/tmp"); echo "the drive under test: $kind"; [ "$kind" != tmpfs ] || bad=$((bad + 1))
if asked release; then
cargo test --locked --release --no-fail-fast --no-run --message-format short > "$O/release" 2>&1 || { tail -n 3 "$O/release"; exit 1; }
for p in $(programs "$O/release"); do
  n=$(basename "$p" | sed 's/-[0-9a-f]*$//'); "$p" > "$O/release-$n.log" 2>&1; ran "release, default features, $n" "$O/release-$n.log" $?
done
fi
cargo test --locked --all-features --no-run --message-format short > "$O/test" 2>&1 || { tail -n 3 "$O/test"; exit 1; }
library=$(programs "$O/test" | grep '/secret_protection_core-')
if asked drive; then
TMPDIR=$O/tmp "$library" files protect::folder os::files > "$O/drive.log" 2>&1; ran "on $kind, the library's tests of files" "$O/drive.log" $?
for n in cleanup_beside_saves api_description network_folder open_volume; do
  TMPDIR=$O/tmp "$(programs "$O/test" | grep "/$n-")" > "$O/drive-$n.log" 2>&1; ran "on $kind, $n" "$O/drive-$n.log" $?
done
fi
if asked android; then
cc -shared -fPIC -O1 -o "$O/as_android.so" "$here/as_android.c" || exit 1
touch "$O/tmp/one"; LD_PRELOAD=$O/as_android.so ln "$O/tmp/one" "$O/tmp/two" 2>/dev/null && { echo "the stand-in gives second names"; bad=$((bad + 1)); }
rm -f "$O/tmp/one" "$O/tmp/two"
# Five tests are built for Linux alone (`cfg(target_os = "linux")`): what they prepare needs a second
# name, and Android's build has none of them.
for_linux=(--skip place::states::a_file_beside_the_name_by_number --skip place::states::a_file_by_its_number
  --skip place::states::a_file_kept_beside_the_name_by_number --skip place::states::a_file_with_a_second_name_by_number
  --skip a_single_saved_name_counts_once_even_if_it_begins_with_cifs)
LD_PRELOAD=$O/as_android.so "$library" "${for_linux[@]}" > "$O/android.log" 2>&1; ran "as Android shows files, the library" "$O/android.log" $?
grep -q '; 5 filtered out' "$O/android.log" || { echo "not five left out"; bad=$((bad + 1)); }
fi
echo "failed: $bad"; [ $bad = 0 ]
