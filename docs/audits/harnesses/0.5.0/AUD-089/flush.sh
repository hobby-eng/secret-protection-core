#!/usr/bin/env bash
# This Linux unit test writes public bytes, then leaves another handle in the writer slot.
set -euo pipefail
test "$#" = 1 && test -x "$1" || { echo 'Pass the Linux library test binary.' >&2; exit 2; }
result=$(strace -f -yy -e trace=fsync,fdatasync "$1" \
    --exact files::options::tests::a_writer_may_leave_another_handle --nocapture 2>&1)
printf '%s\n' "$result"
grep -q 'test result: ok. 1 passed' <<< "$result"
if ! grep -E '(fsync|fdatasync)\(.*spc-options-another-handle-.* = 0' <<< "$result" | grep -qv '/other>'; then
    echo 'No successful file sync in the fixture except for the other handle.' >&2
    exit 1
fi
