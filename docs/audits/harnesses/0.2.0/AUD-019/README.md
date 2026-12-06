# AUD-019 boundary probes

These probes belong to AUD-019 and review commit `5cea35fe4e32e8ed4b68243a58c12435a9cd5669`. They contain no secret or machine-specific input.

- `src/lib.rs` builds three WebAssembly exports. Each calls a public worker-start variant and returns one only when it reports `Unsupported` instead of trapping, including the zero-deadline and terminal variants.
- `src/main.rs` refuses a `WorkArea` larger than `isize::MAX` in a native 32-bit process. It must exit 77 elsewhere. On a supported 32-bit host it reserves no 2 GiB physical buffer: an accepted reservation would be refused before a slice could be formed.
- `run.mjs` executes the three exports in V8 and prints one `passed` line per export.

From the repository root, with the pinned Rust toolchain, Node.js and an audit-owned target directory:

```bash
export CARGO_TARGET_DIR=/home/user/Documents/bip_tools/tmp/secret-protection-core-aud-019-target
cargo build --manifest-path docs/audits/harnesses/0.2.0/AUD-019/Cargo.toml \
  --target wasm32-unknown-unknown --locked --offline
node docs/audits/harnesses/0.2.0/AUD-019/run.mjs \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/debug/spc_aud_019_probes.wasm"
cargo run --manifest-path docs/audits/harnesses/0.2.0/AUD-019/Cargo.toml \
  --target i686-unknown-linux-gnu --locked --offline
```

The last command requires a native 32-bit Linux target and runner. It was not executed in AUD-019 because the review host has no 32-bit runtime; cross-target Clippy of the library and the native Rust slice layout rule are the remaining evidence. On a 64-bit host a direct invocation of the binary exits 77 with `NOT RUN`.
