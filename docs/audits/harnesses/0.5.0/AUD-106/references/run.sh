#!/usr/bin/env bash
# The references against the library, each target for one pass of 30 seconds of wall time, three beside
# one another, then against a copy of the library with one small fault planted for each target, which it
# must notice in the same time. WORK: where copies, builds and results lie. TREE: the source to check, by
# default the repository this lies in. SEEDS: a folder of corpora of the library's own targets to begin from.
# Fails where a build fails, a target runs nothing or finds a difference, or a fault goes unnoticed.
set -uo pipefail
WORK=${WORK:?}; HERE=$(cd "$(dirname "$0")" && pwd); TREE=${TREE:-$(git -C "$HERE" rev-parse --show-toplevel)}
PLACE=docs/audits/harnesses/0.5.0/AUD-106/references; NIGHTLY=nightly-2026-12-19; HOST=x86_64-unknown-linux-gnu
targets=(ref_terminal ref_setting ref_frames ref_uid_map ref_cgroup); O=$WORK/refs-out; mkdir -p "$O"
export WORK O HOST SEEDS=${SEEDS:-} ASAN_OPTIONS=quarantine_size_mb=16

lay() { # COPY: the library with this folder in its place, so that nothing is built in the source
  local copy=$WORK/refs-$1
  rm -rf "$copy"; mkdir -p "$copy/$PLACE"
  cp -r "$TREE"/{Cargo.toml,Cargo.lock,src,tests,examples} "$copy/" || exit 2
  cp -r "$HERE"/{Cargo.toml,Cargo.lock,src,fuzz_targets} "$copy/$PLACE/" || exit 2
  chmod -R u+w "$copy"
}
plant() { # FILE OLD NEW: in the planted copy OLD, which must be there once, becomes NEW
  python3 -I - "$WORK/refs-planted/$1" "$2" "$3" <<'P' || exit 2
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, (path, old, text.count(old))
open(path, "w").write(text.replace(old, new))
P
}
build() {
  cargo +$NIGHTLY fuzz build --fuzz-dir "$WORK/refs-$1/$PLACE" --target $HOST --target-dir "$WORK/target-refs" || exit 1
}
one() { # COPY TARGET
  local at=$O/$1/$2 seeds=$SEEDS/${2#ref_}
  [ "$2" = ref_terminal ] && seeds=${seeds}_filter
  rm -rf "$at" && mkdir -p "$at/corpus" "$at/found"
  [ "$1" = clean ] && [ -n "$SEEDS" ] && [ -d "$seeds" ] && cp -r "$seeds/." "$at/corpus/"
  timeout -k 1 -s INT 29 "$WORK/target-refs/$HOST/release/$2" "$at/corpus" -max_total_time=27 -max_len=512 \
    -rss_limit_mb=600 -print_final_stats=1 -artifact_prefix="$at/found/" > "$at/log" 2>&1
  echo $? > "$at/exit"
}
export -f one
pass() { printf '%s\n' "${targets[@]}" | xargs -P 3 -I{} bash -c "one $1 {}"; }
runs() { sed -n 's/^stat::number_of_executed_units: *//p' "$1/log"; }

bad=0
lay clean; build clean; pass clean
for t in "${targets[@]}"; do
  at=$O/clean/$t; code=$(cat "$at/exit"); n=$(runs "$at")
  [ "$code" = 0 ] && [ "${n:-0}" -gt 0 ] && [ -z "$(ls "$at/found")" ] || bad=$((bad + 1))
  echo "$t: exit $code, ${n:-0} runs, coverage $(grep -o 'cov: [0-9]*' "$at/log" | tail -1 | tr -dc 0-9)"
  [ "$code" = 0 ] || grep -a -m 3 -A 3 'panicked at' "$at/log" | cut -c1-600
done
lay planted
# A sequence of exactly 64 bytes is dropped; a worker without an option is not recognized; an answer
# too long has another error; a range of IDs is one longer; the first mount that holds a control group
# is taken, not the last.
plant src/terminal_filter.rs '0x20..=0x3F if length < LONGEST =>' '0x20..=0x3F if length + 1 < LONGEST =>'
plant src/worker.rs "if digits.len() > 1 && digits.starts_with('0')" "if digits.starts_with('0')"
plant src/worker.rs 'io::ErrorKind::InvalidData,
            "the answer is longer than allowed",' 'io::ErrorKind::InvalidInput,
            "the answer is longer than allowed",'
plant src/os/unix/root.rs '.filter(|&offset| offset < count)?;' '.filter(|&offset| offset <= count)?;'
plant src/swap.rs 'mounts.iter().rev().find_map(|mount| {' 'mounts.iter().find_map(|mount| {'
build planted; pass planted
for t in "${targets[@]}"; do
  at=$O/planted/$t; code=$(cat "$at/exit")
  if [ "$code" != 0 ] && grep -qa 'panicked at .*src/.*\.rs' "$at/log" && [ -n "$(ls "$at/found")" ]; then
    echo "$t: notices its planted fault"
  else
    echo "$t: its planted fault went unnoticed (exit $code, $(runs "$at") runs)"; bad=$((bad + 1))
  fi
done
echo "failed: $bad"; [ $bad = 0 ]
