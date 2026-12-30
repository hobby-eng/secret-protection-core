#!/usr/bin/env bash
# Every test program for Windows, built and linked here, and none of them run: Windows itself runs
# them in CI. It shows that the changed Windows parts of the tests compile and that each call of the
# system they name is one that the import libraries have. TREE: the source. WORK: where the build
# lies. Needs cargo-zigbuild and Zig (ZIG: its folder), which stands in for MinGW's linker.
# Exits non-zero where a program does not link or is missing.
set -uo pipefail
TREE=$(cd "${TREE:-$(git rev-parse --show-toplevel)}" && pwd); O=${WORK:?}/windows-link; mkdir -p "$O"; O=$(cd "$O" && pwd); cd "$TREE" || exit 2
[ -z "${ZIG:-}" ] || export PATH=$ZIG:$PATH
export CARGO_TARGET_DIR=$O/target XDG_CACHE_HOME=$O/cache ZIG_GLOBAL_CACHE_DIR=$O/cache ZIG_LOCAL_CACHE_DIR=$O/cache; bad=0
echo "zig $(zig version)"
for features in "" --all-features; do
  cargo zigbuild --locked --tests $features --profile test --target x86_64-pc-windows-gnu --message-format json > "$O/build" 2> "$O/build.err"; code=$?
  python3 - "$O/build" <<'P'
import json, os, sys
programs = {m["target"]["name"]: m["executable"] for m in map(json.loads, open(sys.argv[1])) if m.get("reason") == "compiler-artifact" and m.get("executable")}
for name, path in sorted(programs.items()):
    head = open(path, "rb").read(2)
    print(f"  {name}: {os.path.getsize(path)} bytes, {'a Windows program' if head == b'MZ' else 'no Windows program'}")
wanted = {"secret_protection_core", "isolation", "worker", "secret_memory", "open_volume", "network_folder", "drive_taken_out", "cleanup_beside_saves", "api_description"}
print("missing:", sorted(wanted - set(programs)) or "none")
sys.exit(bool(wanted - set(programs)))
P
  missing=$?; echo "tests ${features:-with the default features}: exit $code, warnings $(grep -c '^warning' "$O/build.err")"
  [ $code = 0 ] && [ $missing = 0 ] || { bad=$((bad + 1)); tail -n 5 "$O/build.err"; }
done
echo "failed: $bad"; [ $bad = 0 ]
