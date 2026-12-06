#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root. This wrapper only invokes inspection tools.
case "${1:-manifest}" in
  manifest)
    git ls-files src tests Cargo.toml Cargo.lock rust-toolchain.toml |
      LC_ALL=C sort | xargs sha256sum | sha256sum
    ;;
  stack)
    objdump -d -C "${2:?provide the exact native test binary}"
    ;;
  *)
    echo "usage: bash docs/audits/harnesses/0.3.0/AUD-037/reproduce.sh [manifest|stack BINARY]" >&2
    exit 2
    ;;
esac
