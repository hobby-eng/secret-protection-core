#!/usr/bin/env bash
# KIMI-AUD-088: selected, genuinely useful checks from V3 run beside V2 (not a V3 major-release audit):
# compiled machine code (MIR/LLVM IR extracts with lto=off library builds + disassembly of the real
# LTO release consumer artifact), constant-time Memcheck with known-leaky positive control and
# slice == control, dudect timing (>= 2M batches per run, two runs of main cases, positive control ==),
# release panic/abort call-site listing + panic-abort unit tests on nightly, stack-sizes static lower
# bounds, official Unicode 18.0.0 NFKD vectors (SHA-256 pinned) against public Nfkd, bounded GlobalAlloc
# failure via alloc_failure template on explicit contracts, and bounded mutation of src/compare.rs
# and src/display.rs with triage summaries. Runs sequentially after V2 so timing is not self-disturbed.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
export RUSTUP_TOOLCHAIN="$NIGHTLY"
rec() {
  python3 "$HARNESS_DIR/record.py" --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --min-mem-gb 3.5 --env RUSTUP_TOOLCHAIN="$NIGHTLY" "$@"
}
rec_direct() {
  python3 "$HARNESS_DIR/record.py" --no-run-capped --evidence "$EVIDENCE" --cwd "$SNAPSHOT" --env RUSTUP_TOOLCHAIN="$NIGHTLY" "$@"
}
cd "$SNAPSHOT"
failed=0
T="$HARNESS_DIR/v3_tools.py"

# 1. Scratch consumer crates pointing at exact SNAPSHOT, dependency versions pinned to snapshot lock.
rec_direct --name v3-prepare-crates --timeout 120 -- python3 "$HARNESS_DIR/prepare_v3.py" || exit 1
CONSUMER_DIR="$WORK_BASE/v3-run/consumer"
ALLOC_DIR="$WORK_BASE/v3-run/alloc"
DIRS_JSON="$EVIDENCE/v3-scratch-dirs.json"
if [ -f "$DIRS_JSON" ]; then
  CONSUMER_DIR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["consumer"])' "$DIRS_JSON")
  ALLOC_DIR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["alloc"])' "$DIRS_JSON")
fi

rec --name v3-lock-consumer --cwd "$CONSUMER_DIR" --timeout 300 --min-mem-gb 2.5 -- cargo generate-lockfile --offline || failed=$((failed + 1))
rec --name v3-lock-alloc --cwd "$ALLOC_DIR" --timeout 300 --min-mem-gb 2.5 -- cargo generate-lockfile --offline || failed=$((failed + 1))
rec_direct --name v3-lock-versions-verify --timeout 60 -- python3 "$T" check-lock-versions "$CONSUMER_DIR/Cargo.lock" "$EVIDENCE/v3-expected-dep-versions.json" || failed=$((failed + 1))
rec_direct --name v3-lock-expected-alloc-json --timeout 60 -- python3 -c '
import json, pathlib, sys
src = json.loads(pathlib.Path(sys.argv[1]).read_text())
src.pop("unicode-normalization", None)
out = pathlib.Path(sys.argv[2])
out.write_text(json.dumps(src, indent=2) + "\n")
print("alloc expected lock versions (nfkd optional dep omitted because alloc harness builds without nfkd):", src)
' "$EVIDENCE/v3-expected-dep-versions.json" "$EVIDENCE/v3-expected-dep-versions-alloc.json" || failed=$((failed + 1))
rec_direct --name v3-lock-versions-verify-alloc --timeout 60 -- python3 "$T" check-lock-versions "$ALLOC_DIR/Cargo.lock" "$EVIDENCE/v3-expected-dep-versions-alloc.json" || failed=$((failed + 1))

V3_TARGET="$WORK_BASE/v3-target"
rec --name v3-build-main --cwd "$CONSUMER_DIR" --timeout 1800 --mem 10G --min-mem-gb 3.5 -- cargo build --locked --release --offline --bin kimi-v3-main --target-dir "$V3_TARGET" || failed=$((failed + 1))
MAIN_BIN="$V3_TARGET/release/kimi-v3-main"
mkdir -p "$EVIDENCE/artifacts"
if [ -f "$MAIN_BIN" ]; then
  rec_direct --name v3-copy-main-artifact --timeout 60 -- cp "$MAIN_BIN" "$EVIDENCE/artifacts/kimi-v3-main"
  sha256sum "$MAIN_BIN" "$EVIDENCE/artifacts/kimi-v3-main" > "$EVIDENCE/v3-main-artifact.sha256"
  rec_direct --name v3-run-paths-smoke --timeout 120 -- "$MAIN_BIN" paths || failed=$((failed + 1))
else
  echo "main binary missing" >&2
  exit 1
fi
ART_BIN="$EVIDENCE/artifacts/kimi-v3-main"

# 2. Machine code: library MIR/IR/asm extracts (lto=off for standalone object/IR/MIR) + true LTO artifact.
FUNCS_LIB=(equal_bytes "TerminalFilter" "filter" "written" "SecretText" "read_into" "ct_eq" "SecretVec")
mc_lib_args=()
for f in "${FUNCS_LIB[@]}"; do mc_lib_args+=(--function "$f"); done
for spec in "host:x86_64-unknown-linux-gnu" "i686:i686-unknown-linux-gnu"; do
  label=${spec%%:*}; triple=${spec#*:}
  out_dir="$WORK_BASE/mc-lib-$label"
  rec --name "v3-machine-code-lib-$label" --cwd "$SNAPSHOT" --timeout 1800 --mem 8G --min-mem-gb 3.5 \
    --env RUSTFLAGS="-C lto=off" --env CARGO_BUILD_JOBS=2 --env RUSTUP_TOOLCHAIN=1.100.1 -- \
    "$DEEP_CHECKS" machine-code --manifest-path "$SNAPSHOT/Cargo.toml" --features nfkd --target "$triple" \
    --out "$out_dir" "${mc_lib_args[@]}" || true
  rec_direct --name "v3-machine-code-lib-$label-verify" --timeout 120 -- python3 -c '
import pathlib, shutil, sys, json
out = pathlib.Path(sys.argv[1]); ev = pathlib.Path(sys.argv[2])
dst = ev / sys.argv[3]
dst.mkdir(parents=True, exist_ok=True)
md_files = [p for p in out.glob("*.md") if p.is_file()]
for md in md_files:
    shutil.copy2(md, dst / md.name)
    base = md.stem
    sub = out / base
    if sub.is_dir():
        for f in sub.iterdir():
            if f.is_file():
                (dst / base).mkdir(exist_ok=True)
                shutil.copy2(f, dst / base / f.name)
if not md_files:
    print("no machine-code markdown report produced"); sys.exit(1)
print("copied machine-code reports and extracts:", len(md_files))
' "$out_dir" "$EVIDENCE" "v3-machine-code-lib-$label" || failed=$((failed + 1))
  MD=$(find "$out_dir" -maxdepth 1 -name '*.md' -print -quit 2>/dev/null)
  if [ -n "$MD" ]; then
    rec_direct --name "v3-machine-code-lib-$label-summary" --timeout 60 -- python3 "$T" summarize-machine-code "$MD" "$EVIDENCE/v3-machine-code-lib-$label-summary.json" || failed=$((failed + 1))
  fi
done

ART_FUNCS=(
  "paths::path_equal_bytes_32" "paths::path_equal_bytes_4096" "paths::path_secret_push_truncate"
  "paths::path_secret_read_from" "paths::path_secret_text_push" "paths::path_secret_vec_u64"
  "paths::path_closed_secret" "paths::path_nfkd_write" "paths::path_terminal_filter"
  "paths::path_terminal_filter_variants" "paths::path_secret_line" "paths::path_displayable"
  "paths::path_with_cleared_stack" "paths::path_clear_stack_bytes"
)
art_mc_args=()
for f in "${ART_FUNCS[@]}"; do art_mc_args+=(--function "$f"); done
rec_direct --name v3-machine-code-artifact --timeout 600 --env RUSTUP_TOOLCHAIN=1.100.1 -- \
  "$DEEP_CHECKS" machine-code --artifact "$ART_BIN" --out "$EVIDENCE/v3-machine-code-artifact" "${art_mc_args[@]}" || failed=$((failed + 1))
ART_MD=$(find "$EVIDENCE/v3-machine-code-artifact" -maxdepth 1 -name '*.md' -print -quit 2>/dev/null)
[ -n "$ART_MD" ] && rec_direct --name v3-machine-code-artifact-summary --timeout 60 -- python3 "$T" summarize-machine-code "$ART_MD" "$EVIDENCE/v3-machine-code-artifact-summary.json" || failed=$((failed + 1))

# 3. Panic / abort call points of released binary (deep-checks panics does not run cargo).
rec_direct --name v3-panics --timeout 600 --env RUSTUP_TOOLCHAIN=1.100.1 -- \
  "$DEEP_CHECKS" panics --artifact "$ART_BIN" --crate secret_protection_core --crate kimi-v3-main \
  --out "$EVIDENCE/v3-panics.md" || failed=$((failed + 1))
rec_direct --name v3-panics-summary --timeout 60 -- python3 "$T" summarize-panics "$EVIDENCE/v3-panics.md" "$EVIDENCE/v3-panics-summary.json" || failed=$((failed + 1))

# 4. Stack sizes static lower bounds from -Z emit-stack-sizes (nightly, lto=false for per-function sizes).
STACK_TARGET="$WORK_BASE/v3-stack-target"
rec --name v3-stack-build --cwd "$CONSUMER_DIR" --timeout 1800 --mem 10G --min-mem-gb 3.5 \
  --env RUSTFLAGS="-Z emit-stack-sizes" --env CARGO_PROFILE_RELEASE_LTO=false --env CARGO_BUILD_JOBS=2 -- \
  cargo "+$NIGHTLY" build --locked --release --offline --bin kimi-v3-main --target-dir "$STACK_TARGET" || failed=$((failed + 1))
STACK_BIN="$STACK_TARGET/release/kimi-v3-main"
if [ -f "$STACK_BIN" ]; then
  rec_direct --name v3-stack-sizes --timeout 300 --env RUSTUP_TOOLCHAIN=1.100.1 -- \
    "$DEEP_CHECKS" stack-sizes --artifact "$STACK_BIN" \
    --root path_with_cleared_stack --root path_secret_text_push --root path_nfkd_write --root path_clear_stack_bytes \
    --limit 137216 --out "$EVIDENCE/v3-stack-sizes.md" || true
  [ -f "$EVIDENCE/v3-stack-sizes.md" ] && rec_direct --name v3-stack-sizes-read --timeout 60 -- head -80 "$EVIDENCE/v3-stack-sizes.md" || true
fi

# 5. Official Unicode 18.0.0 NormalizationTest NFKD vectors, SHA-256 pinned.
NFKD_FILE=${NORMALIZATION_TEST_FILE:-}
if [ -n "$NFKD_FILE" ] && [ -f "$NFKD_FILE" ]; then
  rec_direct --name v3-nfkd-vector-file-sha --timeout 60 -- bash -c "printf '%s  %s\n' '25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3' '$NFKD_FILE' | sha256sum --check --strict" || failed=$((failed + 1))
  rec_direct --name v3-nfkd-vectors --timeout 900 -- "$ART_BIN" nfkd-vectors "$NFKD_FILE" || failed=$((failed + 1))
else
  echo "NORMALIZATION_TEST_FILE not set or missing" >> "$EVIDENCE/v3-missing-inputs.txt"
  failed=$((failed + 1))
fi

# 6. GlobalAlloc failure via alloc_failure template (unwind release profile for 101 vs SIGABRT).
ALLOC_TARGET="$WORK_BASE/v3-alloc-target"
rec --name v3-build-alloc --cwd "$ALLOC_DIR" --timeout 1800 --mem 8G --min-mem-gb 3.5 -- cargo build --locked --release --offline --bin kimi-v3-alloc --target-dir "$ALLOC_TARGET" || failed=$((failed + 1))
ALLOC_BIN="$ALLOC_TARGET/release/kimi-v3-alloc"
if [ -f "$ALLOC_BIN" ]; then
  rec_direct --name v3-alloc-run --timeout 1200 -- "$ALLOC_BIN" || failed=$((failed + 1))
  [ -f "$EVIDENCE/v3-alloc-run.log" ] && rec_direct --name v3-alloc-summary --timeout 60 -- python3 "$T" summarize-alloc "$EVIDENCE/v3-alloc-run.log" "$EVIDENCE/v3-alloc-summary.json" || true
fi

# 7. Panic-abort tests on --lib unit tests (nightly -Z panic-abort-tests with -C panic=abort).
rec --name v3-panic-abort-lib-tests --cwd "$SNAPSHOT" --timeout 2400 --mem 10G --min-mem-gb 3.5 \
  --env RUSTFLAGS="-C panic=abort -Z panic-abort-tests=yes" --env CARGO_TARGET_DIR="$WORK_BASE/panic-abort-target" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 -- \
  cargo "+$NIGHTLY" test --locked --lib --all-features || true
[ -f "$EVIDENCE/v3-panic-abort-lib-tests.log" ] && rec_direct --name v3-panic-abort-summary --timeout 60 -- python3 "$T" summarize-panic-abort "$EVIDENCE/v3-panic-abort-lib-tests.log" "$EVIDENCE/v3-panic-abort-summary.json" || true

# 8. Timing (quiet after all timing-independent builds above; mutation placed after timing) on idle CPU pinned.
rec_direct --name v3-timing-choose-cpu --timeout 60 -- python3 "$T" choose-cpu "$EVIDENCE/v3-timing-cpu.txt" || failed=$((failed + 1))
CPU=$(cat "$EVIDENCE/v3-timing-cpu.txt" 2>/dev/null || echo 2)
printf 'loadavg before timing: %s\n' "$(cat /proc/loadavg)" > "$EVIDENCE/v3-timing-load.txt"
rec_direct --name v3-timing-control --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-control || failed=$((failed + 1))
rec_direct --name v3-timing-32-run1 --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-32 || failed=$((failed + 1))
rec_direct --name v3-timing-32-run2 --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-32 || failed=$((failed + 1))
rec_direct --name v3-timing-32-randpos --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-32-randpos || failed=$((failed + 1))
rec_direct --name v3-timing-4096-run1 --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-4096 || failed=$((failed + 1))
rec_direct --name v3-timing-4096-run2 --timeout 600 -- taskset -c "$CPU" "$ART_BIN" timing-4096 || failed=$((failed + 1))
printf 'loadavg after timing: %s\n' "$(cat /proc/loadavg)" >> "$EVIDENCE/v3-timing-load.txt"
rec_direct --name v3-timing-verify --timeout 120 -- python3 "$T" timing-verify \
  "$EVIDENCE/v3-timing-control.log" \
  "$EVIDENCE/v3-timing-32-run1.log" "$EVIDENCE/v3-timing-32-run2.log" "$EVIDENCE/v3-timing-32-randpos.log" \
  "$EVIDENCE/v3-timing-4096-run1.log" "$EVIDENCE/v3-timing-4096-run2.log" \
  "$EVIDENCE/v3-timing-summary.json" || failed=$((failed + 1))

# 9. Memcheck under secret marks: known-leaky control (must exit 99), == slice operator, equal_bytes (must exit 0).
VG="$VALGRIND_BIN"
for pair in "memcheck-control:memcheck-control" "memcheck-eq:memcheck-eq" "memcheck-equal-bytes:memcheck-equal-bytes"; do
  name=${pair%%:*}; mode=${pair#*:}
  rec_direct --name "v3-$name" --env VALGRIND_LIB="$VALGRIND_LIB" --timeout 120 -- \
    timeout -k 1 -s INT 60 "$VG" --tool=memcheck --error-exitcode=99 --track-origins=yes --leak-check=no "$ART_BIN" "$mode" || true
done
rec_direct --name v3-memcheck-verify --timeout 60 -- python3 "$T" memcheck-verify \
  "$EVIDENCE/v3-memcheck-control.command.json" "$EVIDENCE/v3-memcheck-eq.command.json" "$EVIDENCE/v3-memcheck-equal-bytes.command.json" \
  "$EVIDENCE/v3-memcheck-summary.json" || failed=$((failed + 1))

# 10. Bounded mutation of pure fast unit-tested modules compare.rs and display.rs on cargo-mutants own temp copies.
MUT_TREE="$WORK_BASE/mutants/tree"
MUT_OUT_PARENT="$WORK_BASE/mutants/out"
MUT_TMP="$WORK_BASE/mutants/tmp"
rec_direct --name v3-prepare-mutants-tree --timeout 300 -- python3 -c '
import pathlib, shutil, sys
tree, out, work, tmp = (pathlib.Path(x).resolve() for x in sys.argv[1:5])
assert tree.parent == out.parent and out.parent.parent == work and tmp.parent == tree.parent and work.name == "kimi-aud088-work", (tree, out, work, tmp)
for p in (tree, out):
    if p.exists():
        shutil.rmtree(p)
tmp.mkdir(parents=True, exist_ok=True)
shutil.copytree(sys.argv[5], tree, ignore=shutil.ignore_patterns("target"))
print("copied mutation tree to", tree)
' "$MUT_TREE" "$MUT_OUT_PARENT" "$WORK_BASE" "$MUT_TMP" "$SNAPSHOT" || failed=$((failed + 1))

rec --name v3-mutants-list --cwd "$MUT_TREE" --timeout 300 --min-mem-gb 3 -- \
  cargo mutants -d "$MUT_TREE" --list --diff --file src/compare.rs --file src/display.rs || failed=$((failed + 1))

rec --name v3-mutants-run --cwd "$MUT_TREE" --timeout 2400 --mem 10G --min-mem-gb 3.5 \
  --env TMPDIR="$MUT_TMP" --env CARGO_BUILD_JOBS=2 -- \
  cargo mutants -d "$MUT_TREE" -j 2 --timeout-multiplier 3 -o "$MUT_OUT_PARENT" \
  --file src/compare.rs --file src/display.rs --cargo-test-arg=--lib || true

MUT_DOT="$MUT_OUT_PARENT/mutants.out"
mkdir -p "$EVIDENCE/v3-mutants"
if [ -d "$MUT_DOT" ]; then
  for f in caught.txt missed.txt timeout.txt unviable.txt outcomes.json; do
    [ -f "$MUT_DOT/$f" ] && cp "$MUT_DOT/$f" "$EVIDENCE/v3-mutants/$f"
  done
  rec_direct --name v3-mutants-summary-raw --timeout 120 -- \
    "$DEEP_CHECKS" mutants-summary "$MUT_DOT" --out "$EVIDENCE/v3-mutants/raw-summary.md" || true
  cp "$EVIDENCE/v3-mutants-list.log" "$EVIDENCE/v3-mutants/all-listed-with-diffs.log"
fi

echo "v3 selected extras required-verification failures: $failed" | tee "$EVIDENCE/v3-stage-result.txt"
exit "$failed"
