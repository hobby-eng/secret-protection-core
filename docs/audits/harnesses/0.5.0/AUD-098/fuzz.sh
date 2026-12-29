#!/usr/bin/env bash
# Every fuzz target of the manifest for one pass of 30 seconds of wall time (27 s of libFuzzer's own),
# built first, four beside one another, on copies of the corpus. WORK: where builds and corpora lie.
set -uo pipefail
WORK=${WORK:?}; NIGHTLY=nightly-2026-12-19; O=$WORK/fuzz-out; mkdir -p "$O"
fuzz=(--fuzz-dir fuzz --target x86_64-unknown-linux-gnu --target-dir "$WORK/target-fuzz")
cargo +$NIGHTLY fuzz build "${fuzz[@]}" || exit 1
mapfile -t targets < <(sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml)
one() {
  mkdir -p "$WORK/corpus/$1" "$O/artifacts/$1"; [ -d "fuzz/corpus/$1" ] && cp -rn "fuzz/corpus/$1/." "$WORK/corpus/$1/"
  timeout -k 1 -s INT 29 "$WORK/target-fuzz/x86_64-unknown-linux-gnu/release/$1" "$WORK/corpus/$1" \
    -max_total_time=27 -rss_limit_mb=1200 -print_final_stats=1 -artifact_prefix="$O/artifacts/$1/" > "$O/$1.log" 2>&1
  echo $? > "$O/$1.exit"
}
export -f one; export WORK O
printf '%s\n' "${targets[@]}" | xargs -P 4 -I{} bash -c 'one {}'
bad=0
for t in "${targets[@]}"; do
  code=$(cat "$O/$t.exit"); runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$O/$t.log")
  [ "$code" = 0 ] && [ "${runs:-0}" -gt 0 ] && [ -z "$(ls "$O/artifacts/$t")" ] || bad=$((bad + 1))
  echo "$t: exit $code, ${runs:-0} runs, coverage $(grep -o 'cov: [0-9]*' "$O/$t.log" | tail -1 | tr -dc 0-9), log $(sha256sum < "$O/$t.log" | cut -c1-16)"
done
echo "targets: ${#targets[@]}, failed: $bad"; [ $bad = 0 ]
