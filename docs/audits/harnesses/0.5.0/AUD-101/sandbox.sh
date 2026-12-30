#!/usr/bin/env bash
# Builds sandbox.rs against this repository, or the copy of the library at CRATE, and runs sandbox.py with it, for
# AUD-101-FUN004 and FUN005. WORK: a new folder on a disk. Needs bash, bwrap, unshare, no root. Exit 0 where each case is right.
set -euo pipefail
: "${WORK:?a new folder}"
HERE=$(cd "$(dirname "$0")" && pwd); export WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"
program=$(bash "$HERE/program.sh" sandbox ${CRATE:+"$CRATE"}); exec python3 -B "$HERE/sandbox.py" "$program"
