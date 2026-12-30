#!/usr/bin/env bash
# The programs and libraries of this workspace that use the library, built with the audited source in
# place of the version each names: does the change of version ask anything of them, and do their own
# tests pass with it? Copies alone are changed.
# SIDE: the folder that holds their repositories. TREE: the audited source. WORK: where the copies
# and builds lie. PART: check (default) builds everything, tests too, the four browser modules for
# WebAssembly; test runs the tests of the copies that a check made. ONLY: the names to take
# (reed-solomon-core, whose copy the others take, before them). BUILT: the folder of WORK/consumers for
# the builds, one for each run at the same time. LIMIT: seconds for the tests of one (900). ARGS: more
# words for `cargo test`, to take a part of the tests alone.
# Exits non-zero where one does not build or a test fails.
set -uo pipefail
SIDE=$(cd "${SIDE:?}" && pwd); TREE=$(cd "${TREE:?}" && pwd); C=${WORK:?}/consumers; mkdir -p "$C"; C=$(cd "$C" && pwd); bad=0
export CARGO_TARGET_DIR=$C/${BUILT:-target} CARGO_NET_OFFLINE=true
modules="dash-shielded-wasm recovery-codex32-wasm recovery-envelope-wasm zcash-orchard-wasm"
ONLY=${ONLY:-reed-solomon-core mhfe_core mhfe mnemocode stego-core stegocode medley $modules}
of() { case " $modules " in *" $1 "*) echo "$SIDE/multi-chain-wallet-tools/packages/$1/rust" ;; *) echo "$SIDE/$1" ;; esac; }
codes=$(sed -nE 's/^version = "([0-9.]+)".*/\1/p' "$SIDE/reed-solomon-core/Cargo.toml" | head -n 1)
least=$(sed -nE 's/^libc = .*"([0-9.]+)".*/\1/p' "$TREE/Cargo.toml" | head -n 1)
moved() { # the copy in FOLDER takes the audited source
  local f; for f in $(grep -rlE '^secret-protection-core = ("|\{)' --include Cargo.toml "$1"); do
    sed -i -E 's/^secret-protection-core = "=0\.4\.1"$/secret-protection-core = "=0.5.0"/; s/^(secret-protection-core = \{.*)version = "=0\.4\.1"/\1version = "=0.5.0"/' "$f"
  done
  sed -i -E "s/^(reed-solomon-core = .*\"=)0\.4\.0\"/\1$codes\"/" "$1/Cargo.toml"
  # A pin of `libc` below what the library asks for has to go up with it.
  if grep -qE '^libc = .*"=0\.2\.' "$1/Cargo.toml" && ! grep -qE "^libc = .*\"=$least\"" "$1/Cargo.toml"; then
    echo "$(basename "$1"): its pin of libc, $(sed -nE 's/^libc = .*"=([0-9.]+)".*/\1/p' "$1/Cargo.toml" | head -n 1), goes up to $least"
    sed -i -E "s/^(libc = .*\"=)0\.2\.[0-9]+\"/\1$least\"/" "$1/Cargo.toml"
  fi
  # The one change of the library's calls that a program here meets, with the line the changelog gives
  # for it: `limit_memory` takes a `u32`. CHANGED=no leaves the program as it is, to see it refused.
  if [ "${CHANGED:-yes}" = yes ]; then
    for f in $(grep -rl '\.limit_memory(cap)' --include '*.rs' "$1/src" 2>/dev/null); do
      echo "$(basename "$1"): ${f#"$1/"} hands limit_memory a u16, changed to u32::from(cap) as the changelog says"
      sed -i 's/\.limit_memory(cap)/.limit_memory(u32::from(cap))/' "$f"
    done
  fi
  printf '\n[patch."https://github.com/hobby-eng/secret-protection-core"]\nsecret-protection-core = { path = "%s" }\n' "$TREE" >> "$1/Cargo.toml"
  local own; own="secret-protection-core = { path = \"$TREE\" }"
  [ "$(basename "$1")" = reed-solomon-core ] || own="$own\nreed-solomon-core = { path = \"$C/reed-solomon-core\" }"
  if grep -q '^\[patch.crates-io\]' "$1/Cargo.toml"; then
    sed -i "s|^\[patch.crates-io\]$|&\n$own|" "$1/Cargo.toml"
  else
    printf "\n[patch.crates-io]\n$own\n" >> "$1/Cargo.toml"
  fi
}
taken() { # a copy without builds, history and records, moved
  rsync -a --delete --exclude /target --exclude .git --exclude node_modules --exclude /docs/audits --exclude /tmp --exclude '/fuzz/target' "$(of "$1")/" "$C/$1/"
  moved "$C/$1"
}
# StegoCode hands its secrets to stego-core, and Medley to both, and each names a commit of them, which
# holds the library's 0.4.1: such a commit is taken from the neighbour's repository, moved in the same
# way, and put in its place. So nothing but the library's version changes for them; reed-solomon-core,
# which stego-core takes from crates.io, moves with it.
named() { # NAME OTHER: the commit of OTHER that NAME's manifest gives, as a copy of its own
  local rev; rev=$(sed -nE "s/^$2 = .*rev = \"([0-9a-f]+)\".*/\1/p" "$C/$1/Cargo.toml" | head -n 1)
  local at=$C/$2-${rev:0:7}
  rm -rf "$at"; mkdir -p "$at"; git -C "$(of "$2")" archive "$rev" | tar -x -C "$at" || exit 2
  moved "$at"
  printf '\n[patch."https://github.com/hobby-eng/%s"]\n%s = { path = "%s" }\n' "$2" "$2" "$at" >> "$C/$1/Cargo.toml"
}
if [ "${PART:-check}" != test ]; then
  for n in $ONLY; do
    taken "$n"
    case $n in stegocode) named stegocode stego-core ;; medley) named medley stego-core; named medley stegocode ;; esac
  done
fi
for n in $ONLY; do
  cd "$C/$n" || exit 2
  state="$(git -C "$(of "$n")" rev-parse --short HEAD), $(git -C "$(of "$n")" status --short . | wc -l) files changed"
  what=(--all-targets) tree=()
  case " $modules " in *" $n "*) what=(--lib --target wasm32-unknown-unknown) tree=(--target wasm32-unknown-unknown) ;; esac
  # The C code of secp256k1 0.11.0 calls memmove, which its own headers for WebAssembly do not name:
  # clang 18 and later take that for an error, whatever the library's version.
  case $n in recovery-envelope-wasm) export CFLAGS_wasm32_unknown_unknown=${CFLAGS_WASM--Wno-error=implicit-function-declaration} ;; *) unset CFLAGS_wasm32_unknown_unknown ;; esac
  if [ "${PART:-check}" = check ]; then
    cargo check --offline "${what[@]}" --message-format short > "$C/$n.check.log" 2>&1; e=$?
    echo "$n ($state): builds, exit $e; $(cargo tree --offline "${tree[@]}" -i secret-protection-core --depth 0 2>/dev/null | sort -u | head -n 2 | sed "s|$TREE|the audited source|" | paste -sd' '); errors $(grep -cE ': error|^error' "$C/$n.check.log"), deprecated $(grep -c 'use of deprecated' "$C/$n.check.log")"
  else
    # No window on the desktop, and nothing of the person's own settings: a home of the run's own.
    mkdir -p "$C/home"
    env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_CACHE_HOME -u XDG_STATE_HOME \
      RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" HOME="$C/home" \
      timeout "${LIMIT:-900}" cargo test --offline --no-fail-fast ${ARGS:-} > "$C/$n.test.log" 2>&1; e=$?
    echo "$n ($state): tests${ARGS:+, $ARGS}, exit $e; ok $(grep -caE '^test .* ok($|,)' "$C/$n.test.log"), failed $(grep -caE '^test .*FAILED' "$C/$n.test.log")"
    grep -aE '^test .*FAILED' "$C/$n.test.log" | sort -u | head -n 8
  fi
  [ $e = 0 ] || { bad=$((bad + 1)); grep -aE '^error' "$C/$n.${PART:-check}.log" | head -n 4 | cut -c1-240; }
done
echo "failed: $bad"; [ $bad = 0 ]
