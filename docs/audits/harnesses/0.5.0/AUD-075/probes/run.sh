#!/usr/bin/env bash
# Builds and runs the probes beside this file against a checkout, with nothing but `rustc` and
# Python: no cargo, no window, nothing written outside the build folder.
#   run.sh <repository> <folder of zeroize 1.9.2> <new build folder> filter [original|m1_...]...
#   run.sh <repository> <folder of zeroize 1.9.2> <new build folder> editor [original|e1_...]...
#   run.sh <repository> <folder of zeroize 1.9.2> <new build folder> model
#   run.sh <repository> <folder of zeroize 1.9.2> <new build folder> clearing [0|1|2|3|s|z]...
# `filter` prints, for the crate's filter and for each planted defect, how often the body of the
# fuzz target `terminal_filter` fails and how often an independent list of what may pass is left,
# then what the module's own unit tests say. `editor` does the same for the line editor of
# src/input.rs and the target `editor`, against a model of what a line should hold. `model` checks
# the screens left up. `clearing` counts the words of a mark left below the caller of
# `with_cleared_stack` (x86-64 Linux).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$1" && pwd) zeroize=$(cd "$2" && pwd) build=$3 what=$4
shift 4
mkdir "$build"
build=$(cd "$build" && pwd)
cp "$here"/*.rs "$here"/*.py "$build"
cd "$build"
compile() { nice -n 19 rustc --edition 2024 -A warnings --extern zeroize=libzeroize.rlib "$@"; }
nice -n 19 rustc --edition 2024 -O --crate-type rlib --crate-name zeroize \
  --cfg 'feature="alloc"' --cap-lints allow "$zeroize/src/lib.rs" -o libzeroize.rlib
case $what in
filter)
  cp "$repo/src/terminal_filter.rs" original.rs
  python3 mutate.py original.rs >/dev/null
  printf '#[path = "filter_under_test.rs"] mod terminal_filter;\n' >unit.rs
  [ $# -gt 0 ] || set -- original m1_query_passes m2_other_c1_pass m3_any_private_mode \
    m4_any_two_byte_escape m5_bel_passes m6_intermediates_pass
  for name in "$@"; do
    echo "== $name"
    cp "$name.rs" filter_under_test.rs
    compile -O --cfg fuzzing filter_oracle.rs -o oracle
    ./oracle 200000 | sed -n 1p
    compile -O --test unit.rs -o unit
    ./unit --test-threads=1 | grep -E 'FAILED|test result' || true
  done
  ;;
editor)
  [ $# -gt 0 ] || set -- original e1_final_byte_enters e2_mouse_report_short \
    e3_console_key_enters e4_backspace_takes_two e5_clear_does_nothing e6_pair_lost
  for name in "$@"; do
    echo "== $name"
    python3 editor_extract.py "$repo" "$name" editor.rs >/dev/null
    compile -O --cfg fuzzing editor.rs -o editor
    ./editor 200000 | sed -n 1p
    compile -O --test editor.rs -o unit
    ./unit --test-threads=1 | grep -E 'FAILED|test result' || true
  done
  ;;
model)
  cp "$repo/src/terminal_filter.rs" filter_under_test.rs
  compile -O -C debug-assertions=on --cfg fuzzing filter_model.rs -o model
  ./model
  ;;
clearing)
  cp "$repo/src/stack.rs" stack_under_test.rs
  cp "$repo/src/os/registers.rs" registers_under_test.rs
  [ $# -gt 0 ] || set -- 0 1 2 3 s z
  for level in "$@"; do
    echo "== opt-level $level"
    for probe in clearing_levels clearing_small; do
      compile -C "opt-level=$level" "$probe.rs" -o "$probe"
      "./$probe"
    done
  done
  ;;
*)
  echo "filter, editor, model or clearing" >&2
  exit 2
  ;;
esac
