#!/usr/bin/env bash
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
expected=2a53fdc847438683c724fe79c25c8b3f0effd321
test "$(git rev-parse HEAD)" = "$expected"

export CARGO_HOME=${CARGO_HOME:-$HOME/Documents/bip_tools/workingspace/cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/Documents/bip_tools/workingspace/rustup}
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
nightly=nightly-2026-12-06
runner="$repo/docs/audits/harnesses/0.5.0/AUD-061/run-command.sh"
filters=(
  worker::tests::a_setting
  worker::tests::a_report_of_other
  worker::tests::only_complete
  worker::tests::whole_process
  worker::tests::a_required_thread
  worker::tests::a_refused_start
  worker::tests::a_roster
  protect::options
  os::tests::a_reservation
  os::tests::unwritten_bytes
  input::tests::utf8
  input::tests::utf16
  input::tests::the_count
  input::tests::keystrokes_cross
  os::unix::worker::tests
  os::allocator
  swap::linux::tests::escapes
  swap::tests::page_files
  swap::tests::a_write_after
  swap::tests::mac_swap
  compare::tests
  os::unix::screen::tests::a_lent_text
)
failed=0
run() {
  local name=$1
  local target=$2
  local flags=$3
  "$runner" "$name" env "MIRIFLAGS=$flags" cargo "+$nightly" miri test --locked --offline \
    --all-features --lib --target "$target" -- "${filters[@]}" || failed=1
}
run miri-x86_64-unknown-linux-gnu x86_64-unknown-linux-gnu -Zmiri-strict-provenance
run miri-tree-borrows x86_64-unknown-linux-gnu "-Zmiri-strict-provenance -Zmiri-tree-borrows"
run miri-i686-unknown-linux-gnu i686-unknown-linux-gnu -Zmiri-strict-provenance
run miri-s390x-unknown-linux-gnu s390x-unknown-linux-gnu -Zmiri-strict-provenance
exit "$failed"
