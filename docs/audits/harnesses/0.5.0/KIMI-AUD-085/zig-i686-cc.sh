#!/usr/bin/env bash
# C linker driver for i686-unknown-linux-gnu tests through zig cc (32-bit glibc, ABI >= 2.28).
set -euo pipefail
exec "${ZIG:-zig}" cc -target i686-linux-gnu.2.28 "$@"
