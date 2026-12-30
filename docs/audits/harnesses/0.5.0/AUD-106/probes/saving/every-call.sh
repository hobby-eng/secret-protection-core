#!/usr/bin/env bash
# every-call.sh ONE WORK KIND...: each call of a save of `one` failing once with EIO and EMFILE; prints
# an answer Ok whose result is not whole, and what stays though neither the answer nor remove_left names it.
# The empty folder of `granted` is the program's own, made before the save. Exit 0 when nothing is odd.
O=$1 W=$2; shift 2; wrong=0
for kind; do
  mkdir "$W/k"; chmod 700 "$W/k"; TMPDIR=$W strace -f -qq -o "$W/k.trace" "$O" "$W/k" "$kind" >/dev/null 2>&1
  whole=$(cd "$W/k" && find . -mindepth 1 -printf '%M %p\n' | sort); rm -rf "$W/k"
  python3 - "$W/k.trace" >"$W/k.calls" <<'PY'
import collections, re, sys
before, inside = collections.Counter(), 0
for line in open(sys.argv[1], errors="replace"):
    call = re.match(r"\d+\s+(\w+)\(", line)
    if not call: continue
    name = call.group(1)
    if name == "getpriority": inside += 1; continue
    before[name] += 1
    if inside == 1 and name not in ("mmap", "munmap", "brk", "getrandom"): print(name, before[name])
PY
  runs=0 fine=0 refused=0 odd=0
  while read -r name at; do for error in EIO EMFILE; do
    mkdir "$W/k"; chmod 700 "$W/k"
    out=$(TMPDIR=$W timeout 20 strace -f -qq -o /dev/null -e trace="$name" -e inject="$name:error=$error:when=$at" "$O" "$W/k" "$kind" 2>&1)
    now=$(cd "$W/k" && find . -mindepth 1 -printf '%M %p\n' | sort); runs=$((runs + 1))
    if [[ $out == "answer: Ok"* ]]; then fine=$((fine + 1)); [ "$now" = "$whole" ] || { odd=$((odd + 1)); echo "ODD $kind $name $at $error: Ok but $now"; }
    else refused=$((refused + 1))
      while read -r _ path; do [ -z "$path" ] && continue; [ "$kind $path" = "granted ./saved" ] && continue; top=${path#./}; top=${top%%/*}
        [[ $out == *"$W/k/$top\""* ]] || { odd=$((odd + 1)); echo "ODD $kind $name $at $error: $path stays unnamed: ${out:0:160}"; }; done <<<"$now"
    fi; rm -rf "$W/k"
  done; done <"$W/k.calls"
  echo "$kind: $(wc -l <"$W/k.calls") calls, $runs runs, $fine Ok and whole, $refused refused, $odd odd"; wrong=$((wrong + odd))
done; rm -f "$W/k.trace" "$W/k.calls"; [ "$wrong" = 0 ]
