#!/usr/bin/env bash
# Failed saves beside other programs' files on a file system that keeps whole seconds, for AUD-101-FUN006.
# Runs coarse-times.rs against a copy of the library (CRATE, or this repository) in which the times of
# files are cut to STEP nanoseconds (a second), the clock is not. WORK: a new folder on ext4, XFS or
# F2FS, which give the number of a removed file to the next one. Exit 0 where no answer names a copy that is gone.
set -uo pipefail
: "${WORK:?a new folder}"
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"; wrong=0
copy=$(mktemp -d "$WORK/crate-XXXX"); tar -C "${CRATE:-$ROOT}" --exclude=./target --exclude=./.git --exclude=./docs/audits -c . | tar -C "$copy" -x
python3 - "$copy/src/os/files/mark.rs" "${STEP:-1000000000}" <<'P' || exit 2
import re, sys
text = open(sys.argv[1]).read(); cut = f"    let nanoseconds = nanoseconds - nanoseconds % {sys.argv[2]};\n"
own = text.find("fn file_time(")
if own < 0:  # The state reviewed has one function for both: the clock gets its own.
    a = text.index("fn time("); b = text.index("\n}\n", a) + 3; clock = text[a:b].replace("fn time(", "fn clock(")
    a = text.index("fn coarse_now("); c = text.index("\n}\n", a); text = text[:a] + text[a:c].replace("    time(", "    clock(") + text[c:] + "\n" + clock
    own = text.index("fn time(")
at = text.index("    let since = ", own) if "    let since = " in text[own:text.index("\n}\n", own)] else text.index("    time(seconds", own)
open(sys.argv[1], "w").write(text[:at] + cut + text[at:])
P
program=$(WORK=$WORK bash "$HERE/program.sh" coarse-times "$copy") || exit 2
for case in beside fill; do timeout -s KILL 60 "$program" $case "$(mktemp -d "$WORK/$case-XXXX")" || wrong=1; done
exit $wrong
