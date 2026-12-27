#!/usr/bin/env bash
# Record both comparisons before returning a failure for either discrepancy.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
output=$(bash "$here/pty.sh")
printf '%s\n' "$output"
failed=0
if [[ $(grep -c '^SPC count=0 ' <<< "$output") != 3 ]]; then
    echo 'The timed reads disagree.' >&2
    failed=1
fi
for end in master slave; do
    if ! grep -Eq "^$end (direct=true guard=true|direct=false guard=false)$" <<< "$output"; then
        echo "The two answers disagree on the $end." >&2
        failed=1
    fi
done
exit "$failed"
