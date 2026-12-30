#!/usr/bin/env bash
# Run from the crate root with WORK set to a private scratch directory.
set -euo pipefail
export CARGO_NET_OFFLINE=true
out=$(mktemp -d "${WORK:?Set WORK}/contract.XXXXXXXX")
trap_script=docs/audits/harnesses/0.5.0/AUD-103/contract.rs
args=()
cargo build --locked --lib --all-features --message-format=json > "$out/build.jsonl"
jq -r 'select(.reason == "compiler-artifact") | .target.name as $name |
    .filenames[] | select(endswith(".rlib") or endswith(".so")) | [$name,.] | @tsv' \
    "$out/build.jsonl" > "$out/libraries"
while IFS=$'\t' read -r name path; do
    args+=("-Ldependency=${path%/*}")
    case "$name" in
        secret_protection_core|libc) args+=(--extern "$name=$path") ;;
    esac
done < "$out/libraries"
rustc --edition=2024 "$trap_script" "${args[@]}" -o "$out/contract"
for mode in wait delayed save; do
    (cd "$out" && timeout 60 ./contract "$mode") | tee "$out/$mode.log"
done
# The earlier harness reports measurements. Check every trial and both save outcomes.
awk '/^(plain|ticks): [0-9]+ ms until the job stopped$/ && $2 >= 1000 {ok[$1]++}
     END {exit !(NR == 6 && ok["plain:"] == 3 && ok["ticks:"] == 3)}' "$out/wait.log"
awk '/^command: .*code: 8, signal: None, refused: false .*notification: Some\(Interrupt\)$/ {ok++}
     /^late: no job stop$/ {normal++}
     /^late-ticks: no job stop$/ {ticks++}
     END {exit !(NR == 12 && ok == 6 && normal == 3 && ticks == 3)}' "$out/delayed.log"
printf '%s\n' 'control: NotFound' 'writer: WriteZero' | cmp - "$out/save.log"
# The former no_run example had a test attribute that left its body out.
awk '/^```rust,no_run$/ {block=$0; take=1; next}
     take {block=block ORS $0}
     /^```$/ && take {if (block ~ /fault_injection::refuse_access_changes/) {
         print block; hits++
     } take=0}
     END {exit (hits != 1)}' docs/API.md > "$out/guide.md"
sed 's/refuse_access_changes/no_call_named_aud104/' "$out/guide.md" > "$out/altered.md"
rustdoc --edition=2024 --test "$out/guide.md" "${args[@]}" | tee "$out/guide.log"
grep -Fq '1 passed; 0 failed' "$out/guide.log"
if rustdoc --edition=2024 --test "$out/altered.md" "${args[@]}" > "$out/altered.log" 2>&1; then
    echo "The compiler accepted a nonexistent function." >&2
    exit 1
else
    echo "Altered example exited with $?"
fi
grep -F 'error[E0425]' "$out/altered.log" | grep -F 'no_call_named_aud104'
