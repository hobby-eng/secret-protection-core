#!/usr/bin/env bash
# KIMI-AUD-088 recovery for binary-path checks skipped or failed to launch in the first tests.sh run.
# Root cause of first-pass failure: tests.sh BINS python snippet read sys.stdin while log path was
# argv[1] (no stdin redirect), yielding empty binary paths; unguarded ln then failed and set -e
# (inherited from common.sh because set -uo pipefail does not clear -e) aborted tests.sh before
# non-utf8/i686/wasm/wine steps and before tests-summary.txt. tests.sh on disk is fixed; this script
# runs the affected checks with real binary paths under new fix-* receipts and runs skipped steps
# under their original unused receipt names (distinct Cargo target dirs from supply.sh).
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
failed=0

python3 - "$EVIDENCE/host-bins-json.log" "$EVIDENCE/host-test-binaries-fixed.txt" <<'PY'
import json, sys
inp, outp = sys.argv[1], sys.argv[2]
rows = []
for l in open(inp):
    if l.startswith("{"):
        m = json.loads(l)
        if m.get("executable") and m.get("profile", {}).get("test"):
            rows.append((m["target"]["name"], m["executable"]))
open(outp, "w").write("".join(f"{n} {p}\n" for n, p in rows))
print("parsed test executables from host-bins-json.log:", len(rows))
PY
if [ $? -ne 0 ]; then echo "failed to parse host-bins-json.log"; exit 2; fi

bin_for() { awk -v n="$1" '$1==n {print $2; exit}' "$EVIDENCE/host-test-binaries-fixed.txt"; }
LIB=$(bin_for secret_protection_core)
MEMBIN=$(bin_for secret_memory)
WORKERBIN=$(bin_for worker)
ISOBIN=$(bin_for isolation)
printf 'LIB=%s\nMEMBIN=%s\nWORKERBIN=%s\nISOBIN=%s\n' "$LIB" "$MEMBIN" "$WORKERBIN" "$ISOBIN" > "$EVIDENCE/fixed-binary-paths.txt"
for b in "$LIB" "$MEMBIN" "$WORKERBIN" "$ISOBIN"; do
  if [ -z "$b" ] || [ ! -x "$b" ]; then echo "missing executable binary path: $b"; exit 3; fi
done

# Direct invocations (record.py in --no-run-capped mode, capped admission 2.5 GB)
rd() {
  local name=$1
  shift
  python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name "$name" --timeout 1500 --min-mem-gb 2.0 -- "$@" || failed=$((failed + 1))
}

# Cargo invocations via run-capped memory ceilings with explicit env and CARGO_TARGET_DIR outside supply's
rc_cargo() {
  local name=$1
  shift
  python3 "$HARNESS_DIR/record.py" --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name "$name" --timeout 2400 --mem 8G --min-mem-gb 2.0 --env CARGO_BUILD_JOBS=3 "$@" || failed=$((failed + 1))
}

rd fix-named-user "$LIB" --nocapture files
rd fix-named-user-verify python3 -c '
import sys
text = open(sys.argv[1]).read()
ok = "not checked here" not in text and "FAILED" not in text and ("... ok" in text or "test result: ok" in text) and len(text.strip()) > 50
print("fix-named-user-verify content check ok:", ok)
sys.exit(0 if ok else 1)
' "$EVIDENCE/fix-named-user.log"

rd fix-named-lock prlimit --memlock=0:0 "$ISOBIN"
rd fix-named-lock-verify python3 "$HARNESS_DIR/verify_binary_fix.py" --named-lock-check "$EVIDENCE"

for limit in 0 4096 8192 12288 16384 32768 65536; do
  rd "fix-memory-limit-$limit" prlimit --memlock="$limit:$limit" "$MEMBIN"
  rd "fix-kept-limit-$limit" prlimit --memlock="$limit:$limit" "$LIB" --exact os::kept::tests::a_full_cache_gives_its_pages_back_in_a_process_of_its_own
  rd "fix-kept-child-limit-$limit" env SECRET_PROTECTION_CORE_KEPT_ALONE=1 prlimit --memlock="$limit:$limit" "$LIB" --exact os::kept::tests::a_full_cache_gives_its_pages_back_for_a_refused_lock --ignored --nocapture
done

for limit in 8192 12288; do
  for phase in quiet shared again; do
    if [ "$phase" = shared ]; then
      python3 -I "$HARNESS_DIR/hold_secretmem.py" 30 > "$EVIDENCE/fixed-holder-$limit.out" 2>&1 &
      holder=$!
      for _ in $(seq 50); do grep -q holding "$EVIDENCE/fixed-holder-$limit.out" && break; sleep 0.1; done
    fi
    rd "fix-gated-$limit-$phase" env SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS=gated prlimit --memlock="$limit:$limit" "$MEMBIN"
    if [ "$phase" = shared ]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
  done
done

LINKS="$WORK_BASE/nonutf8-links-fixed"
rm -rf "$LINKS"
mkdir -p "$LINKS"
FF=$(printf '\xff')
for spec in "lb:$LIB" "sm:$MEMBIN" "wk:$WORKERBIN" "is:$ISOBIN"; do
  short=${spec%%:*}; bin=${spec#*:}
  ln -f "$bin" "$LINKS/$short$FF" || failed=$((failed + 1))
  if [ "$short" = lb ]; then
    rd "fix-non-utf8-$short" bash -c "cd '$LINKS' && exec -a $short ./$short\$(printf '\\xff') protect::tests::guard_pages_lie_on_both_sides stack::tests::work_runs_on_a_protected_stack_and_panics_come_back"
  else
    rd "fix-non-utf8-$short" bash -c "cd '$LINKS' && exec -a $short ./$short\$(printf '\\xff')"
  fi
done

echo "fix-* steps failures so far: $failed" | tee "$EVIDENCE/rerun-binary-checks-summary.txt"

# Skipped i686 steps (original receipt names - unused in first pass)
I686ENV=(--env CARGO_TARGET_DIR="$TEST_TARGET" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 --env CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="$HARNESS_DIR/zig-i686-cc.sh" --env ZIG="$ZIG_DIR/zig")
rc_cargo i686-test-debug "${I686ENV[@]}" -- cargo test --locked --no-fail-fast --target i686-unknown-linux-gnu
rc_cargo i686-awake-uncaptured "${I686ENV[@]}" -- cargo test --locked --target i686-unknown-linux-gnu --lib -- --nocapture awake::tests
rc_cargo i686-release-stack-registers --env CARGO_TARGET_DIR="$TEST_TARGET" --env CARGO_BUILD_JOBS=2 --env CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="$HARNESS_DIR/zig-i686-cc.sh" --env ZIG="$ZIG_DIR/zig" -- cargo test --locked --release --target i686-unknown-linux-gnu --lib -- --nocapture stack:: os::registers

# Skipped wasm steps (original receipt names)
rec --name wasm-build --timeout 1800 --mem 8G --min-mem-gb 2.0 --env CARGO_BUILD_JOBS=3 -- cargo build --locked --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown --target-dir "$WORK_BASE/wasm-target" || failed=$((failed + 1))
python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name wasm-node-run --timeout 600 --min-mem-gb 2.0 -- node wasm/run.mjs "$WORK_BASE/wasm-target/wasm32-unknown-unknown/release/secret_protection_core_wasm_checks.wasm" || failed=$((failed + 1))

# Skipped Wine steps (original receipt names)
rec --name wine-build --timeout 1800 --mem 8G --min-mem-gb 2.0 --env CARGO_BUILD_JOBS=3 -- cargo zigbuild --locked --tests --profile test --target x86_64-pc-windows-gnu --target-dir "$WORK_BASE/wine-target" --message-format=json-render-diagnostics || failed=$((failed + 1))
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
  python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name wine-units --timeout 400 --min-mem-gb 2.0 -- \
    env WINEPREFIX="$WORK_BASE/wineprefix" WINE_TIME=300 "$HARNESS_DIR/wine-runner.sh" "$WINEEXE" os::windows::place os::windows::console os::windows::capture os::windows::worker files::tests::a_leftover --test-threads=2 || true
else
  echo "wine exe not found after zigbuild" >> "$EVIDENCE/wine-missing.txt"
  failed=$((failed + 1))
fi

python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name wine-verify --timeout 60 --min-mem-gb 2.0 -- python3 -c '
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

# Final verifications: fix-* group and prior findings matrix
python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name fix-binary-checks-verify --timeout 120 --min-mem-gb 1.0 -- \
  python3 "$HARNESS_DIR/verify_binary_fix.py" "$EVIDENCE" "$EVIDENCE/binary-fix-verified.json" || failed=$((failed + 1))

python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --name prior-findings-verify --timeout 120 --min-mem-gb 1.0 -- \
  python3 "$HARNESS_DIR/verify_prior_findings.py" "$EVIDENCE" "$SNAPSHOT" "$EVIDENCE/prior-findings-verification.json" || failed=$((failed + 1))

python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" post-binary-recovery > "$EVIDENCE/integrity-post-binary-recovery.json" || failed=$((failed + 1))

echo "rerun binary checks total failures: $failed" | tee -a "$EVIDENCE/rerun-binary-checks-summary.txt"
exit "$failed"
