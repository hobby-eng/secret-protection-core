#!/usr/bin/env bash
# run.sh WORK [COVERAGE]: every check of this folder, from the root of the repository. WORK is a new folder on a
# disk, outside the repository. COVERAGE is the folder of a kept coverage measurement (coverage.json, tests.log).
#   TREE      another copy of the source to check
#   OLD       the commit whose code must be the same but for comments, or a folder with a copy of it
#   RELEASED  the release of 2026-12-26, which passed a signal on twice, as a commit or a folder: the control of
#             steps.py. It is left out, and said so, where this is not to be had.
#   RUNS      the number of runs of each case at the terminal (20)
# Exit 0 where every check holds. Made-up bytes only; no root, no network.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tree=$(realpath "${TREE:-$here/../../../../..}")
work=$(realpath -m "${1:?a new folder on a disk}") coverage=${2:+$(realpath "$2")}
mkdir "$work" || exit 2
failed=0

copy() { # COMMIT-OR-FOLDER NAME: prints a folder with that state of the repository, or fails
  if [ -d "$1/src" ]; then realpath "$1"; return; fi
  # From the root of the repository: elsewhere `git archive` takes only the folder it is called in.
  mkdir "$work/$2" && git -C "$(git -C "$here" rev-parse --show-toplevel)" archive "$1" 2>/dev/null | tar -x -C "$work/$2" 2>/dev/null && [ -d "$work/$2/src" ] && echo "$work/$2"
}
build() { # SOURCE NAME: builds the programs of probes/ against SOURCE and prints the folder they are in
  mkdir "$work/build-$2" && cp -r "$here/probes" "$work/build-$2/" || return
  sed -i "s|path = \"\(\.\./\)*\.\.\"|path = \"$1\"|" "$work/build-$2/probes/Cargo.toml"
  CARGO_TARGET_DIR=$work/target-$2 cargo build -q --offline --manifest-path "$work/build-$2/probes/Cargo.toml" >&2 && echo "$work/target-$2/debug"
}
part() { # NAME COMMAND...: its output, and whether it held
  echo "== $1"; "${@:2}"; local e=$?; [ $e = 0 ] || { failed=1; echo "== $1: FAILED with $e"; }
}

bin=$(build "$tree" now) || exit 2
if old=$(copy "${OLD:-35c372165494d6f8a93bf3dc0a28cb43426da6db}" old); then
  part "the code but for comments, by proc-macro2" "$bin/tokens" "$old/src" "$tree/src"
  part "the code but for comments, by a small lexer" python3 "$here/strip.py" "$old/src" "$tree/src"
else
  failed=1; echo "== the code but for comments: FAILED, the earlier commit is not here; name one with OLD"
fi
cd "$tree" && part "the texts of the release" python3 "$here/texts.py" ${coverage:+"$coverage"}
part "one key, one signal" python3 "$here/keys.py" "$bin/keys" "$work/keys" "${RUNS:-20}"
part "a signal as a command starts, at each call" python3 "$here/early.py" "$bin/keys" "$work/early"
part "a signal as a command starts, at each instruction" python3 "$here/steps.py" "$bin/keys" "$work/steps"
if released=$(copy "${RELEASED:-b2abcd0d8373de7e061706266794f00471ec3678}" released) && theirs=$(build "$released" released); then
  part "the control: the same with the release of 2026-12-26" python3 "$here/steps.py" "$theirs/keys" "$work/steps-released" twice
else
  echo "== the control of steps.py: left out, the release of 2026-12-26 is not here; name it with RELEASED"
fi
part "saves that are killed" python3 "$here/saves.py" "$bin/saves" "$work/saves"
part "the macOS step on FAT32 and exFAT volumes" python3 "$here/step.py" "$tree/.github/workflows/ci.yml"
echo "exit $failed"; exit $failed
