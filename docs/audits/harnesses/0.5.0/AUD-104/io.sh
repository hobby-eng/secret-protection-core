#!/usr/bin/env bash
# Expect correct behavior even when a single metadata read or flush fails.
# Use fresh scratch folders. Derive ordinals from this executable's own controls.
set -euo pipefail
bin=$(realpath "${1:?path to the compiled leftover probe}")
out=$(mktemp -d "${WORK:?private scratch folder}/check.XXXXXXXX")
trace=statx,rename,renameat,renameat2,unlink,unlinkat,fsync,fdatasync,syncfs
run_case() {
    local mode=$1 label=$2
    shift 2
    mkdir -m700 "$out/$label"
    (cd "$out/$label" && strace -qq -e trace="$trace" "$@" -o "$out/$label.trace" "$bin" "$mode")
}
run_case cancel cancel
failures=0
for mode in fill beside retry; do
    echo "control $mode"
    run_case "$mode" "$mode"
    case "$mode" in
        fill|beside)
            call=statx
            n=$(awk '/^statx\(/{n++} /AT_STATX_DONT_SYNC/ && /STATX_INO/ {print n; exit}' "$out/$mode.trace")
            ;;
        retry)
            call=fsync
            n=$(awk '/^fsync\(/{n++} /^rename\(/{m++} END {if (m==2 && n==4) print 3}' "$out/$mode.trace")
            ;;
    esac
    test -n "$n"
    for trial in 1 2 3; do
        label=$mode-$trial
        echo "$label $call $n"
        status=0
        run_case "$mode" "$label" --inject="$call:error=EIO:when=$n" || status=$?
        grep -F '(INJECTED)' "$out/$label.trace" | grep -F 'EIO'
        if (( status )); then
            failures=$((failures+1))
        fi
    done
done
echo "Unmet expectations $failures of 9"
test "$failures" = 0
