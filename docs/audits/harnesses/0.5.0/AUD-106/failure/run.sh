#!/usr/bin/env bash
# run.sh FOLDER [LIBRARY]: builds the programs of this folder and runs their checks, on Linux on
# x86-64. FOLDER is new or empty and takes the copy that is built, the folders of the saves and the
# lists: put it on the file system to try. LIBRARY is the library to check, else this repository.
# DEEP_CHECKS=PROGRAM names the workspace's `deep-checks`, whose list of functions is written too.
# The exit code is 0 only where every check passed and every control was caught.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
[ $# -ge 1 ] && mkdir -p "$1" && folder=$(cd "$1" && pwd) || { echo "run.sh FOLDER [LIBRARY]" >&2; exit 2; }
library=$(cd "${2:-$here/../../../../../..}" && pwd) || exit 2
[ -e "$folder/saves" ] && { echo "$folder is not empty" >&2; exit 2; }
target=${CARGO_TARGET_DIR:-$folder/target}
mkdir -p "$folder/harness" "$folder/saves" && cp -r "$here/src" "$here/Cargo.toml" "$folder/harness/" || exit 2
sed -i "s#path = \"../../../../../..\"#path = \"$library\"#" "$folder/harness/Cargo.toml" || exit 2
cp "$library/Cargo.lock" "$folder/harness/Cargo.lock" && chmod u+w "$folder/harness/Cargo.lock" || exit 2

failed=0
step() { # NAME COMMAND...: runs it and notes a failure
  local name=$1; shift
  echo; echo "## $name"; "$@"; local ended=$?
  echo "($name ended with $ended)"
  [ $ended = 0 ] || failed=1
}
build() { # a build that fails ends the script: what an older build left would be run in its place
  echo; echo "## cargo build $*"
  (cd "$folder/harness" && CARGO_TARGET_DIR="$target" cargo build "$@") || { echo "the build failed"; exit 1; }
}

build --profile unwinding --bin refused --bin prints
mkdir "$folder/saves/once" "$folder/saves/after"
step "Each request for memory refused once" "$target/unwinding/refused" "$folder/saves/once" once
step "Each request and every later one refused" "$target/unwinding/refused" "$folder/saves/after" after
step "A marked secret in what is printed" "$target/unwinding/prints"
build --release --bin whole-api
for crate in secret_protection_core whole_api; do
  step "Where $crate can panic or end" python3 "$here/points.py" "$target/release/whole-api" "$crate" "$here/panics.md"
  [ -n "${DEEP_CHECKS:-}" ] &&
    step "The functions of $crate" "$DEEP_CHECKS" panics --artifact "$target/release/whole-api" --crate "$crate" --out "$folder/panics-$crate.md"
done
step "The planted panic is listed" bash -c \
  'python3 "$0" "$1" whole_api | command grep -F "planted: a control of the check"' "$here/points.py" "$target/release/whole-api"
echo; [ $failed = 0 ] && echo "every check passed" || echo "a check failed"
exit $failed
