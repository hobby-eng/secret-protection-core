#!/usr/bin/env bash
# AUD-082: that the checks which leave something out on this system say so (AUD-081-BLD001 to BLD003):
# the library's tests as root, for which a user namespace is enough, and as an ordinary user; the worker
# tests where others may attach, in a user namespace, with and without CI set; the lock of all memory
# under a limit of nothing. One record per command (run-command.sh). Exits non-zero where one is silent.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-082/run-command.sh
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2} EVIDENCE=${EVIDENCE:-docs/audits/AUD-082-evidence}
failed=0; wrong() { echo "wrong: $1"; failed=$((failed + 1)); }
bins=$(cargo test --locked --no-run --message-format=json 2>/dev/null | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')
lib=$(printf '%s\n' "$bins" | grep '/secret_protection_core-'); worker=$(printf '%s\n' "$bins" | grep '/worker-'); isolation=$(printf '%s\n' "$bins" | grep '/isolation-')
said() { grep -c 'not checked here' "$EVIDENCE/$1.log"; }
"$run" named-root unshare -r "$lib" --nocapture || wrong named-root
"$run" named-user "$lib" --nocapture files || wrong named-user
[ "$(grep -c 'root may change a folder whatever its mode' "$EVIDENCE/named-root.log")" = 8 ] || wrong "the eight tests of files as root"
[ "$(said named-user)" = 0 ] || wrong "a line for an ordinary user"
"$run" named-attach env -u CI unshare --user --map-current-user "$worker" || wrong named-attach
[ "$(said named-attach)" = 1 ] || wrong "no line where others may attach"
"$run" named-attach-ci env CI=true unshare --user --map-current-user "$worker" && wrong "CI passes where others may attach"
"$run" named-attach-allowed env CI=true SECRET_PROTECTION_CORE_ATTACHING_ALLOWED=1 unshare --user --map-current-user "$worker" || wrong named-attach-allowed
"$run" named-lock prlimit --memlock=0:0 "$isolation" || wrong named-lock
grep -q 'not checked here: a lock of all memory that took' "$EVIDENCE/named-lock.log" || wrong "no line for the lock"
echo "failed: $failed"
exit "$failed"
