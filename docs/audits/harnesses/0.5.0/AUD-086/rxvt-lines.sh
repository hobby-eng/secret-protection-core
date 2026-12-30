#!/usr/bin/env bash
# Gives the fuzz target `editor` four typed lines and tells whether its model reads them as the
# crate does. Run from the repository's root; exits with 1 where one line differs.
set -euo pipefail
nightly=${NIGHTLY:-nightly}
folder=${FOLDER:-target/aud086}
fuzz=(--fuzz-dir fuzz --target x86_64-unknown-linux-gnu --target-dir "$folder/fuzz")
mkdir -p "$folder/lines" "$folder/found"
# The first byte sets the capacity, the second the encoding: 0 is UTF-8, 1 is UTF-16.
python3 - "$folder/lines" <<'LINES'
import pathlib, sys
lines = {
    # Shift+Home, Shift+Delete and Shift+F11 as rxvt sends them, each before typed characters.
    "rxvt": "1\x1b[7$2345\x1b[3$a6\x1b[23$b\r",
    # Two answers of a terminal about its modes, whose `$` ends no sequence.
    "report": "a\x1b[?2026;1$yb\x1b[4;1$yc\r",
}
for name, line in lines.items():
    for kind, encoding in enumerate(("utf-8", "utf-16-le")):
        path = pathlib.Path(sys.argv[1], f"{name}-{encoding}")
        path.write_bytes(bytes([64, kind]) + line.encode(encoding))
LINES
cargo "+$nightly" fuzz build "${fuzz[@]}" editor
differ=0
for line in "$folder"/lines/*; do
    if cargo "+$nightly" fuzz run "${fuzz[@]}" editor "$line" -- "-artifact_prefix=$folder/found/" > "$folder/run.log" 2>&1; then
        echo "$(basename "$line"): read alike"
    elif grep -q "the line is not what was typed" "$folder/run.log"; then
        echo "$(basename "$line"): read differently"
        differ=1
    else
        cat "$folder/run.log"
        exit 2
    fi
done
exit "$differ"
