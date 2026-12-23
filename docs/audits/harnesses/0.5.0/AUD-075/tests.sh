#!/usr/bin/env bash
# AUD-075: the host's tests in the debug and release profiles, with all features, the CI's focused
# runs, the lock-limit matrix of the memory program and the lib's kept-page check, the gated role
# with another process of the user holding secret memory, and the programs run through a path that
# is not UTF-8. One record per command (run-command.sh). PART=suites runs the suites alone and
# PART=limits the rest, which needs the user's lock limit for itself: nothing else that locks memory
# may run beside it. Exits non-zero when any command failed.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=docs/audits/harnesses/0.5.0/AUD-075
run=$here/run-command.sh
export EVIDENCE=${EVIDENCE:-docs/audits/AUD-075-evidence}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2}
failed=0
step() { "$run" "$@" || failed=$((failed + 1)); }

if [ "${PART:-all}" != limits ]; then
step test-debug cargo test --locked --no-fail-fast
step test-release cargo test --locked --release --no-fail-fast
step test-all-features cargo test --locked --all-features --no-fail-fast
step test-fault-injection-doc cargo test --locked --features fault-injection --doc fault_injection
step test-release-stack-registers cargo test --locked --release --lib -- --nocapture stack:: os::registers
step test-awake-uncaptured cargo test --locked --lib -- --nocapture awake::tests
step test-own-folder-uncaptured cargo test --locked --lib limits_come_only_from_the_process_own_folder -- --nocapture
! grep -q skipped "$EVIDENCE/test-own-folder-uncaptured.log" || { echo "own folder: skipped"; failed=$((failed + 1)); }
step build-abort-example cargo build --locked --release --example abort_on_panic
step test-abort-example env SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$PWD/target/release/examples/abort_on_panic" \
  cargo test --locked --test isolation
grep -q '^test a build that aborts on a panic puts the terminal back and leaves the screen \.\.\. ok$' \
  "$EVIDENCE/test-abort-example.log" || { echo "abort example: no ok line"; failed=$((failed + 1)); }

fi
if [ "${PART:-all}" != suites ]; then
# The test programs of the debug profile.
bins=$(cargo test --locked --no-run --message-format=json 2>/dev/null | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')
lib=$(printf '%s\n' "$bins" | grep '/secret_protection_core-')
memory=$(printf '%s\n' "$bins" | grep '/secret_memory-')
for limit in 0 4096 8192 12288 16384 32768 65536; do
  step "memory-limit-$limit" prlimit --memlock="$limit:$limit" "$memory"
  step "kept-limit-$limit" prlimit --memlock="$limit:$limit" "$lib" --exact \
    os::kept::tests::a_full_cache_gives_its_pages_back_in_a_process_of_its_own
  step "kept-child-limit-$limit" env SECRET_PROTECTION_CORE_KEPT_ALONE=1 prlimit --memlock="$limit:$limit" \
    "$lib" --exact os::kept::tests::a_full_cache_gives_its_pages_back_for_a_refused_lock --ignored --nocapture
done

# The gated role: alone, while another process of the user holds a page of secret memory, alone.
for limit in 8192 12288; do
  for phase in quiet shared again; do
    if [ "$phase" = shared ]; then
      python3 -I "$here/hold_secretmem.py" 30 > "$EVIDENCE/holder-$limit.out" 2>&1 &
      holder=$!
      for _ in $(seq 50); do grep -q holding "$EVIDENCE/holder-$limit.out" && break; sleep 0.1; done
    fi
    step "gated-$limit-$phase" env SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS=gated prlimit --memlock="$limit:$limit" "$memory"
    if [ "$phase" = shared ]; then kill "$holder"; wait "$holder" 2>/dev/null; fi
  done
done

# Each program run through a hard link whose name ends in the byte FF, with an ASCII argv[0], as
# libtest needs one: a mapped path that is not UTF-8.
links=$PWD/../tmp/spc-aud075/links
rm -rf "$links"; mkdir -p "$links"
ff=$(printf '\xff')
for bin in $bins; do
  case "$bin" in */secret_protection_core-*) short=lb ;; */secret_memory-*) short=sm ;; */worker-*) short=wk ;; */isolation-*) short=is ;; *) continue ;; esac
  ln "$bin" "$links/$short$ff"
  if [ "$short" = lb ]; then
    step "non-utf8-$short" bash -c "cd '$links' && exec -a $short ./$short\$(printf '\\xff') protect::tests::guard_pages_lie_on_both_sides stack::tests::work_runs_on_a_protected_stack_and_panics_come_back"
  else
    step "non-utf8-$short" bash -c "cd '$links' && exec -a $short ./$short\$(printf '\\xff')"
  fi
done
rm -rf "$links"
fi
echo "failed commands: $failed"
exit "$failed"
