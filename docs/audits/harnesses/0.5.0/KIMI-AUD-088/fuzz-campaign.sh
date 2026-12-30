#!/usr/bin/env bash
# KIMI-AUD-088: every fuzz target of fuzz/Cargo.toml, built first with the pinned nightly and
# cargo-fuzz 0.13.2, then run alone and sequentially for -max_total_time=27 inside
# timeout -k 1 -s INT 29 (SIGINT at 29 s, SIGKILL at 30 s), so no target runs longer than 30 seconds.
# Only exit 0 with executed units counted clean. Corpora and crash artifacts live outside SNAPSHOT;
# cmin minimizes a fresh copy of each run's corpus, also under the 30 s outer guard. Lockfile hashes
# and snapshot integrity are checked before and after. Exits non-zero if any target is not clean.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
export CARGO_BUILD_JOBS=2

sha256sum Cargo.lock fuzz/Cargo.lock wasm/Cargo.lock > "$EVIDENCE/lock-hashes-before-fuzz.txt"
python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" pre-fuzz > "$EVIDENCE/integrity-pre-fuzz.json" || { cat "$EVIDENCE/integrity-pre-fuzz.json"; exit 1; }

rec --name fuzz-fetch --timeout 600 --mem 2G --env CARGO_BUILD_JOBS=2 -- \
  cargo "+$NIGHTLY" fetch --locked --manifest-path fuzz/Cargo.toml || exit 1
rec --name fuzz-build --timeout 1800 --mem 10G --min-mem-gb 3.5 --env CARGO_BUILD_JOBS=2 -- \
  cargo "+$NIGHTLY" fuzz build --fuzz-dir fuzz --target x86_64-unknown-linux-gnu --target-dir "$FUZZ_TARGET_DIR" || exit 1

mapfile -t TARGETS < <(sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml)
printf '%s\n' "${TARGETS[@]}" > "$EVIDENCE/fuzz-targets.txt"
[ "${#TARGETS[@]}" = 15 ] || { echo "expected 15 fuzz targets, got ${#TARGETS[@]}"; exit 1; }

printf 'target\texit\twall_s\tlibfuzzer_s\truns\tcov\tft\tcorpus_before\tcorpus_after\tlog_sha256\n' > "$EVIDENCE/fuzz-summary.tsv"
: > "$EVIDENCE/fuzz-failed.txt"
for t in "${TARGETS[@]}"; do
  mkdir -p "$EVIDENCE/fuzz-artifacts/$t" "$WORK_BASE/corpus/$t"
  if [ -d "fuzz/corpus/$t" ]; then cp -a "fuzz/corpus/$t/." "$WORK_BASE/corpus/$t/"; fi
  before=$(find "$WORK_BASE/corpus/$t" -type f | wc -l)
  rec --name "fuzz-$t" --max-temp 83 --min-mem-gb 2.5 --timeout 40 --mem 4G --env CARGO_BUILD_JOBS=2 -- \
    timeout -k 1 -s INT 29 cargo "+$NIGHTLY" fuzz run --fuzz-dir fuzz --target x86_64-unknown-linux-gnu \
    --target-dir "$FUZZ_TARGET_DIR" "$t" "$WORK_BASE/corpus/$t" -- \
    -max_total_time=27 -print_final_stats=1 -artifact_prefix="$EVIDENCE/fuzz-artifacts/$t/"
  status=$?
  python3 - "$t" "$status" "$before" "$WORK_BASE/corpus/$t" "$EVIDENCE/fuzz-$t.log" "$EVIDENCE/fuzz-$t.command.json" >> "$EVIDENCE/fuzz-summary.tsv" <<'PY'
import json, pathlib, re, sys
t, status, before, cdir, logp, recp = sys.argv[1:7]
log = pathlib.Path(logp).read_text(errors="replace")
rec = json.loads(pathlib.Path(recp).read_text())
def grab(pat):
    m = re.findall(pat, log)
    return m[-1] if m else ""
runs = grab(r"stat::number_of_executed_units:\s*(\d+)") or grab(r"Done (\d+) runs")
lfs = grab(r"Done \d+ runs in (\d+) second") or grab(r"stat::elapsed_sec:\s*(\d+)")
cov = grab(r"#\d+\s+DONE\s+cov:\s*(\d+)") or grab(r"cov:\s*(\d+)\s+ft:")
ft = grab(r"cov:\s*\d+\s+ft:\s*(\d+)")
after = sum(1 for p in pathlib.Path(cdir).rglob("*") if p.is_file())
clean = (int(status) == 0 and runs.isdigit() and int(runs) > 0 and float(rec["durationSeconds"]) <= 30.5
         and not re.search(r"ERROR: AddressSanitizer|SUMMARY: AddressSanitizer|Test unit written to", log))
print("\t".join([t, status, str(rec["durationSeconds"]), lfs, runs, cov, ft, before, str(after), rec["logSha256"]]))
pathlib.Path(logp).with_suffix(".clean").write_text("yes\n" if clean else "no\n")
PY
  [ "$(cat "$EVIDENCE/fuzz-$t.clean")" = "yes" ] || echo "$t" >> "$EVIDENCE/fuzz-failed.txt"

  mkdir -p "$WORK_BASE/tmp"
  cmin_dir="$WORK_BASE/cmin-in/$t"
  mkdir -p "$WORK_BASE/cmin-in"
  if [ ! -d "$cmin_dir" ]; then cp -a "$WORK_BASE/corpus/$t" "$cmin_dir"; fi
  rec --name "fuzz-cmin-$t" --max-temp 84 --min-mem-gb 2.5 --timeout 35 --mem 4G --env CARGO_BUILD_JOBS=2 --env TMPDIR="$WORK_BASE/tmp" -- \
    timeout -k 1 -s INT 29 cargo "+$NIGHTLY" fuzz cmin --fuzz-dir fuzz --target x86_64-unknown-linux-gnu \
    --target-dir "$FUZZ_TARGET_DIR" "$t" "$cmin_dir" -- -max_total_time=20 || true
done

sha256sum --check "$EVIDENCE/lock-hashes-before-fuzz.txt" > "$EVIDENCE/fuzz-locks-check.log" 2>&1 || echo "lockfiles" >> "$EVIDENCE/fuzz-failed.txt"
python3 "$HARNESS_DIR/integrity.py" "$SNAPSHOT" "$EVIDENCE/source-sha256.json" post-fuzz > "$EVIDENCE/integrity-post-fuzz.json" || echo "integrity" >> "$EVIDENCE/fuzz-failed.txt"
cat "$EVIDENCE/fuzz-summary.tsv"
echo "fuzz failed entries: $(wc -l < "$EVIDENCE/fuzz-failed.txt")"
[ ! -s "$EVIDENCE/fuzz-failed.txt" ]
