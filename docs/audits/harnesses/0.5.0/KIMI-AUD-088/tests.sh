#!/usr/bin/env bash
# KIMI-AUD-088: host suites in debug and release (default and all features), CI focused runs, the
# checks that must show their omissions, abort-on-panic consumer on a pty, codegen warnings, strace
# terminal rule, root/userns/memlock-limit named cases, kept-page lock limits, non-UTF-8 executable
# paths, i686 linked through zig and run natively, wasm32 release checks in Node, and a Wine
# supplementary run of Windows GNU units. Cargo commands run through run-capped; direct binary
# invocations use rec_direct. Exits non-zero when a required gate fails.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
failed=0
step() { rec --name "$1" --timeout 1800 --mem 8G --min-mem-gb 3.5 --env CARGO_TARGET_DIR="$TEST_TARGET" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 -- "${@:2}" || failed=$((failed + 1)); }
step_heavy() { rec --name "$1" --timeout 2400 --mem 10G --min-mem-gb 3.5 --env CARGO_TARGET_DIR="$TEST_TARGET" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 -- "${@:2}" || failed=$((failed + 1)); }
dstep() { rec_direct --name "$1" --timeout 900 -- "${@:2}" || failed=$((failed + 1)); }

step test-debug cargo test --locked --no-fail-fast
step test-all-features cargo test --locked --all-features --no-fail-fast
step_heavy test-release cargo test --locked --release --no-fail-fast
step_heavy test-release-all-features cargo test --locked --release --all-features --no-fail-fast
step test-fault-injection-doc cargo test --locked --features fault-injection --doc fault_injection
step test-nfkd cargo test --locked --features nfkd --lib nfkd::
step test-awake-uncaptured cargo test --locked --lib -- --nocapture awake::tests
step test-own-folder-uncaptured cargo test --locked --lib limits_come_only_from_the_process_own_folder -- --nocapture
if grep -q 'not checked here' "$EVIDENCE/test-own-folder-uncaptured.log"; then echo "own folder omitted a part"; failed=$((failed + 1)); fi
step test-release-stack-registers cargo test --locked --release --lib -- --nocapture stack:: os::registers

step codegen-debug-build cargo test --locked --no-run
step_heavy codegen-release-build cargo test --locked --release --lib --no-run
rec_direct --name codegen-warnings-check --timeout 60 -- bash -c "! grep -E '^warning' '$EVIDENCE/codegen-debug-build.log' '$EVIDENCE/codegen-release-build.log'" || failed=$((failed + 1))

step strace-test-build cargo test --locked --no-run --lib --message-format=json
LIBTEST=$(python3 -c 'import json,sys; print([m["executable"] for l in open(sys.argv[1]) if l.startswith("{") for m in [json.loads(l)] if m.get("executable") and m["target"]["name"]=="secret_protection_core" and m["profile"]["test"]][-1])' "$EVIDENCE/strace-test-build.log")
dstep strace-terminal-run strace -f -qq -e trace=ioctl -o "$EVIDENCE/ioctl.log" "$LIBTEST" os::unix::terminal --test-threads=1
rec_direct --name strace-verify --timeout 60 -- bash -c "
  grep -q TCFLSH '$EVIDENCE/ioctl.log' &&
  ! grep -E 'TCSET[ASX][WF]|TCSBRK' '$EVIDENCE/ioctl.log' &&
  ! grep -rnE 'libc::(\{[^}]*)?(TCSADRAIN|TCSAFLUSH|TIOCSETA[WF]|TIOCDRAIN|tcdrain|tcsendbreak)' src
" || failed=$((failed + 1))

step build-abort-example cargo build --locked --release --example abort_on_panic
mkdir -p "$EVIDENCE/artifacts"
rec_direct --name copy-abort-example --timeout 60 -- cp "$TEST_TARGET/release/examples/abort_on_panic" "$EVIDENCE/artifacts/abort_on_panic"
sha256sum "$TEST_TARGET/release/examples/abort_on_panic" "$EVIDENCE/artifacts/abort_on_panic" > "$EVIDENCE/abort-artifact-hashes-before.txt"
step test-abort-example env SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$EVIDENCE/artifacts/abort_on_panic" cargo test --locked --test isolation
grep -q '^test a build that aborts on a panic puts the terminal back and leaves the screen \.\.\. ok$' "$EVIDENCE/test-abort-example.log" || { echo "abort example ok line missing"; failed=$((failed + 1)); }
sha256sum --check "$EVIDENCE/abort-artifact-hashes-before.txt" > "$EVIDENCE/abort-artifact-verify.log" 2>&1 || { echo "abort binary changed"; failed=$((failed + 1)); }

step host-bins-json cargo test --locked --no-run --message-format=json
BINS=$(python3 -c 'import json,sys
for l in open(sys.argv[1]):
    if l.startswith("{"):
        m=json.loads(l)
        if m.get("executable") and m["profile"]["test"]: print(m["target"]["name"], m["executable"])' "$EVIDENCE/host-bins-json.log")
bin_for() { printf '%s\n' "$BINS" | awk -v n="$1" '$1==n {print $2; exit}'; }
LIB=$(bin_for secret_protection_core)
MEMBIN=$(bin_for secret_memory)
WORKERBIN=$(bin_for worker)
ISOBIN=$(bin_for isolation)
printf '%s\n' "$BINS" > "$EVIDENCE/host-test-binaries.txt"
for _bin in "$LIB" "$MEMBIN" "$WORKERBIN" "$ISOBIN"; do
  if [ ! -x "$_bin" ]; then echo "host binary path not executable: $_bin"; failed=$((failed + 1)); fi
done

dstep named-user "$LIB" --nocapture files
: > "$EVIDENCE/tests-blocked-env.txt"
userns_map=0
if rec_direct --name userns-map-probe --timeout 30 -- unshare --user --map-root-user true; then
  userns_map=1
fi
if [ "$userns_map" = 1 ]; then
  dstep named-root unshare -r "$LIB" --nocapture
  dstep named-attach env -u CI unshare --user --map-current-user "$WORKERBIN"
  if rec_direct --name negative-attach-ci --timeout 900 -- env CI=true unshare --user --map-current-user "$WORKERBIN"; then
    echo "worker passed with CI=true where attaching is allowed"; failed=$((failed + 1))
  fi
  dstep named-attach-allowed env CI=true SECRET_PROTECTION_CORE_ATTACHING_ALLOWED=1 unshare --user --map-current-user "$WORKERBIN"
  rec_direct --name named-root-verify --timeout 60 -- python3 -c '
import sys
text=open(sys.argv[1]).read()
n=text.count("root may change a folder whatever its mode")
print("root omission mentions:", n)
sys.exit(0 if n >= 8 and "FAILED" not in text else 1)
' "$EVIDENCE/named-root.log" || failed=$((failed + 1))
else
  for blocked_name in named-root named-attach negative-attach-ci named-attach-allowed named-root-verify; do
    rec_direct --name "$blocked_name" --timeout 30 -- python3 -c 'import sys; print("BLOCKED: host AppArmor refuses unprivileged uid_map writes (EPERM), see userns-map-probe.log; check not run", file=sys.stderr); sys.exit(77)' || true
    echo "$blocked_name" >> "$EVIDENCE/tests-blocked-env.txt"
  done
fi
rec_direct --name named-user-verify --timeout 60 -- python3 -c '
import sys
text=open(sys.argv[1]).read()
sys.exit(0 if "not checked here" not in text and "FAILED" not in text and ("... ok" in text or "test result:" in text) and len(text.strip()) > 50 else 1)
' "$EVIDENCE/named-user.log" || failed=$((failed + 1))

dstep named-lock prlimit --memlock=0:0 "$ISOBIN"
grep -q 'not checked here: a lock of all memory that took' "$EVIDENCE/named-lock.log" || { echo "named-lock omitted reason"; failed=$((failed + 1)); }

for limit in 0 4096 8192 12288 16384 32768 65536; do
  dstep "memory-limit-$limit" prlimit --memlock="$limit:$limit" "$MEMBIN"
  dstep "kept-limit-$limit" prlimit --memlock="$limit:$limit" "$LIB" --exact os::kept::tests::a_full_cache_gives_its_pages_back_in_a_process_of_its_own
  dstep "kept-child-limit-$limit" env SECRET_PROTECTION_CORE_KEPT_ALONE=1 prlimit --memlock="$limit:$limit" "$LIB" --exact os::kept::tests::a_full_cache_gives_its_pages_back_for_a_refused_lock --ignored --nocapture
done

for limit in 8192 12288; do
  for phase in quiet shared again; do
    if [ "$phase" = shared ]; then
      python3 -I "$HARNESS_DIR/hold_secretmem.py" 30 > "$EVIDENCE/holder-$limit.out" 2>&1 &
      holder=$!
      for _ in $(seq 50); do grep -q holding "$EVIDENCE/holder-$limit.out" && break; sleep 0.1; done
    fi
    dstep "gated-$limit-$phase" env SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS=gated prlimit --memlock="$limit:$limit" "$MEMBIN"
    if [ "$phase" = shared ]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
  done
done

LINKS="$WORK_BASE/nonutf8-links"
mkdir -p "$LINKS"
FF=$(printf '\xff')
for spec in "lb:$LIB" "sm:$MEMBIN" "wk:$WORKERBIN" "is:$ISOBIN"; do
  short=${spec%%:*}; bin=${spec#*:}
  ln -f "$bin" "$LINKS/$short$FF"
  if [ "$short" = lb ]; then
    dstep "non-utf8-$short" bash -c "cd '$LINKS' && exec -a $short ./$short\$(printf '\\xff') protect::tests::guard_pages_lie_on_both_sides stack::tests::work_runs_on_a_protected_stack_and_panics_come_back"
  else
    dstep "non-utf8-$short" bash -c "cd '$LINKS' && exec -a $short ./$short\$(printf '\\xff')"
  fi
done

I686ENV=(--env CARGO_TARGET_DIR="$TEST_TARGET" --env CARGO_BUILD_JOBS=2 --env CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="$HARNESS_DIR/zig-i686-cc.sh" --env ZIG="$ZIG_DIR/zig")
rec --name i686-test-debug --timeout 1800 --mem 8G "${I686ENV[@]}" -- cargo test --locked --no-fail-fast --target i686-unknown-linux-gnu || failed=$((failed + 1))
rec --name i686-awake-uncaptured --timeout 900 --mem 8G "${I686ENV[@]}" -- cargo test --locked --target i686-unknown-linux-gnu --lib -- --nocapture awake::tests || failed=$((failed + 1))
rec --name i686-release-stack-registers --timeout 2400 --mem 10G --min-mem-gb 3.5 "${I686ENV[@]}" -- cargo test --locked --release --target i686-unknown-linux-gnu --lib -- --nocapture stack:: os::registers || failed=$((failed + 1))

WASM_TARGET_DIR="$WORK_BASE/wasm-target"
rec --name wasm-build --timeout 1800 --mem 8G --min-mem-gb 3.5 -- cargo build --locked --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown --target-dir "$WASM_TARGET_DIR" || failed=$((failed + 1))
rec_direct --name wasm-node-run --timeout 600 -- node wasm/run.mjs "$WASM_TARGET_DIR/wasm32-unknown-unknown/release/secret_protection_core_wasm_checks.wasm" || failed=$((failed + 1))

rec --name wine-build --timeout 1800 --mem 8G -- cargo zigbuild --locked --tests --profile test --target x86_64-pc-windows-gnu --target-dir "$WORK_BASE/wine-target" --message-format=json-render-diagnostics || failed=$((failed + 1))
WINEEXE=$(python3 -c 'import json,sys
found=[]
for l in open(sys.argv[1]):
    if l.startswith("{"):
        try: m=json.loads(l)
        except ValueError: continue
        e=m.get("executable")
        if e and e.endswith(".exe") and m["target"]["name"]=="secret_protection_core": found.append(e)
print(found[-1] if found else "")' "$EVIDENCE/wine-build.log" 2>/dev/null || true)
if [ -n "$WINEEXE" ] && [ -f "$WINEEXE" ]; then
  rec_direct --name wine-units --env WINEPREFIX="$WORK_BASE/wineprefix" --env WINE_TIME=300 --timeout 400 -- \
    "$HARNESS_DIR/wine-runner.sh" "$WINEEXE" os::windows::place os::windows::console os::windows::capture os::windows::worker files::tests::a_leftover --test-threads=2 || true
else
  echo "wine exe not found after zigbuild" >> "$EVIDENCE/wine-missing.txt"
  failed=$((failed + 1))
fi

rec_direct --name wine-verify --timeout 60 -- python3 -c '
import pathlib, re, sys
p = pathlib.Path(sys.argv[1]) / "wine-units.log"
if not p.exists(): sys.exit(1)
t = p.read_text(errors="replace").replace("\r", "")
failed_tests = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", t, re.M)))
expected = sorted([
    "os::windows::place::tests::a_private_folder_that_stays_after_a_failure_is_recorded",
    "os::windows::place::tests::a_save_whose_drive_goes_away_says_that_its_copy_stays",
    "os::windows::place::tests::what_cannot_be_identified_does_not_stay",
    "os::windows::worker::tests::a_worker_is_made_with_its_access_lists",
    "os::windows::worker::tests::the_first_starts_make_their_profile_in_turn",
])
m = re.findall(r"test result: .*? (\d+) passed; (\d+) failed", t)
print("wine summary:", m[-1] if m else None, "failed tests match expected:", failed_tests == expected)
sys.exit(0 if failed_tests == expected and m else 1)
' "$EVIDENCE" || failed=$((failed + 1))

WINEPREFIX="$WORK_BASE/wineprefix" wineserver -k >/dev/null 2>&1 || true
python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" post-tests > "$EVIDENCE/integrity-post-tests.json" || failed=$((failed + 1))
echo "tests stage gate failures: $failed" | tee "$EVIDENCE/tests-summary.txt"
exit "$failed"
