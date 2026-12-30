#!/usr/bin/env bash
# every-call.sh PROGRAM: each file call of each way to save, and of the cleanups after it, fails
# once with EIO, one at a time, in a fresh folder and process; every_call.rs checks what holds then,
# and before that, without a failure, that the run does all that it is to be tried on.
set -euo pipefail
bin=$(realpath "${1:?path to the compiled every_call}")
out=$(mktemp -d "${WORK:?private scratch folder}/every.XXXXXXXX")
calls=openat,mkdir,mkdirat,statx,newfstatat,fstat,fstatfs,fchmod,fchmodat,getdents64,link,linkat
calls+=,rename,renameat,renameat2,unlink,unlinkat,rmdir,fsync,fdatasync,fcntl,write,readlink,getcwd
one() {
    local way=$1 writer=$2 phase=$3 call=$4 n=$5 label
    label=$way-$writer-$phase-$call-$n
    mkdir -m700 "$out/$label" "$out/$label/home"
    if ! (cd "$out/$label" && strace -qq -e trace="$calls" -e inject="$call:error=EIO:when=$n" \
        -o "$out/$label.trace" "$bin" "$way" "$writer" back "$phase" "$call" \
        > "$out/$label.out" 2>&1); then
        echo "$label: $(grep -vE '^note: run|^$' "$out/$label.out" | tail -n 2 | tr '\n' ' ')"
    elif [[ $(phases "$out/$label.trace" '\(INJECTED\)$') != "$phase $call" ]]; then
        echo "$label: that call did not fail there"
    fi
}
# The calls of a trace that match, each with its phase; the marks lie outside.
phases() {
    awk -v wanted="$2" '
        /spc-(begin-|end)/ { on = "" }
        $0 ~ wanted { call = $0; sub(/\(.*/, "", call); print (on ? on : "outside"), call }
        /spc-begin-/ { on = $0; sub(/.*spc-begin-/, "", on); sub(/".*/, "", on) }' "$1"
}
export -f one phases
export bin out calls
for way in file folder file-beside folder-beside granted reserved; do
    for writer in works fails renames; do
        # What is saved in a reserved file has no name of the save's to rename.
        [[ $way-$writer = reserved-renames ]] && continue
        label=$way-$writer
        mkdir -m700 "$out/$label" "$out/$label/home"
        if ! (cd "$out/$label" && strace -qq -e trace="$calls" -o "$out/$label.trace" \
            "$bin" "$way" "$writer" back > "$out/$label.out" 2>&1); then
            echo "$label, without a failure: $(tail -n 3 "$out/$label.out")" >&2
            exit 1
        fi
        phases "$out/$label.trace" . | awk -v way="$way" -v writer="$writer" '
            { n[$2]++ } $1 != "outside" { print way, writer, $1, $2, n[$2] }'
    done
done > "$out/all"
xargs -P "$(nproc)" -L 1 bash -c 'one "$@"' _ < "$out/all" > "$out/unmet"
sort "$out/unmet"
echo "$(wc -l < "$out/unmet") of $(wc -l < "$out/all") calls that failed left an answer that is wrong"
test ! -s "$out/unmet"
