#!/usr/bin/env bash
# Everything of this folder in one run: the archives of the three targets that were read and their
# extracts, the rules over them, then on this machine the comparisons under Memcheck and by the
# clock, and last the x86-64 archive with cargo's default release profile, under the same rules.
# From the repository's root:
#   run.sh OUT DEEP_CHECKS [VALGRIND [CPU]]
# A step that fails does not stop the others; the exit code is 1 if any did.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1 tool=$2 valgrind=${3:-valgrind} cpu=${4:-0}
failed=0
step() {
  echo "=== $1"
  shift
  "$@" || { echo "FAILED, exit $?"; failed=1; }
}
step "archives and extracts" "$here/build.sh" "$out" "$tool"
step "rules over the extracts" python3 "$here/check_extracts.py" "$out/extracts"
step "programs for this machine" cargo build --locked --offline --release \
  --manifest-path "$here/consumer/Cargo.toml" --target-dir "$out/target"
step "Memcheck" "$here/memcheck.sh" "$out/target/release" "$valgrind"
step "time" taskset -c "$cpu" "$out/target/release/time_compare"
# A program's own profile is what counts, and cargo's default unwinds and links without LTO.
step "the same built with cargo's default release profile" env CARGO_PROFILE_RELEASE_PANIC=unwind \
  CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  MORE='compare::equal_bytes|protect::Secret as core::ops::drop::Drop|os::typed::Typed<|Pages>::wipe_any' \
  "$here/build.sh" "$out/default" "$tool" x86_64-unknown-linux-gnu
step "rules over those extracts" python3 "$here/check_extracts.py" "$out/default/extracts"
exit "$failed"
