#!/usr/bin/env bash
# AUD-082: the WebAssembly checks in Node, and the unit tests of the saves, the console, the capture and
# the worker built for Windows, under Wine, which keeps no access lists and has no AppContainer: the five
# tests that need one of them are named below and must be the only ones that fail. WINE is the command that runs a Windows program.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-082/run-command.sh
evidence=${EVIDENCE:-docs/audits/AUD-082-evidence}; failed=0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
"$run" wasm-build cargo build --locked --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown || exit 1
"$run" wasm-run node wasm/run.mjs wasm/target/wasm32-unknown-unknown/release/secret_protection_core_wasm_checks.wasm || failed=1
"$run" wine-build cargo zigbuild --locked --tests --profile test --target x86_64-pc-windows-gnu --message-format=json-render-diagnostics || exit 1
program=$(python3 -c '
import json, sys
print([m["executable"] for l in open(sys.argv[1]) if l.startswith("{") for m in [json.loads(l)] if m.get("executable") and m["target"]["name"] == "secret_protection_core"][-1])' "$evidence/wine-build.log")
"$run" wine-units ${WINE:-wine} "$program" os::windows::place os::windows::console os::windows::capture os::windows::worker files::tests::a_leftover --test-threads=2
wrong=$(tr -d '\r' < "$evidence/wine-units.log" | sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' | sort | tr '\n' ' ')
tr -d '\r' < "$evidence/wine-units.log" | grep "^test result"
echo "failed under Wine: $wrong"
[ "$wrong" = "os::windows::place::tests::a_private_folder_that_stays_after_a_failure_is_recorded os::windows::place::tests::a_save_whose_drive_goes_away_says_that_its_copy_stays os::windows::place::tests::what_cannot_be_identified_does_not_stay os::windows::worker::tests::a_worker_is_made_with_its_access_lists os::windows::worker::tests::the_first_starts_make_their_profile_in_turn " ] || failed=1
exit "$failed"
