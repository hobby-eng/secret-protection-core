#!/usr/bin/env bash
# Record what each existing test role actually exercised on the local Linux host.
set -euo pipefail
test "$#" = 1 && test -x "$1" || { echo 'Pass the Linux secret_memory test executable.' >&2; exit 2; }
binary="$1"
mapfile -t calls < <(sed -n 's/^    ("\([^"]*\)", ||.*/\1/p' tests/secret_memory/heap.rs)
[[ "${#calls[@]}" == 14 ]]
sha256sum "$binary"
for index in "${!calls[@]}"; do
    for mode in once on; do
        ordinal=1
        while true; do
            answer=0
            SECRET_PROTECTION_CORE_TEST_HEAP_CALL="$index $ordinal $mode" "$binary" || answer=$?
            case "$answer" in
                0) ordinal=$((ordinal + 1)) ;;
                42) break ;;
                *) echo "${calls[$index]} $mode $ordinal failed ($answer)" >&2; exit 1 ;;
            esac
        done
        printf '%s %s %d\n' "${calls[$index]}" "$mode" "$((ordinal - 1))"
    done
done
for first in 'full at first' 'room at first'; do
    answer=0
    SECRET_PROTECTION_CORE_TEST_HEAP_CALL="$first" "$binary" || answer=$?
    [[ "$answer" == 0 || "$answer" == 43 ]]
    printf '%s %d\n' "$first" "$answer"
    if [[ "$first" == 'full at first' ]]; then
        before="$answer"
    else
        [[ "$answer" == "$before" ]]
    fi
done
