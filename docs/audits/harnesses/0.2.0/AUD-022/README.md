# AUD-022 WebAssembly checks

This fixture exercises the public WebAssembly behavior reviewed in [AUD-022](../../../0.2.0.md#aud-022) at `2c312c6b1aea9e66b26ae4fdaa4b25e331d4539c`. Inputs are synthetic, require no network and contain no secrets.

From the repository root, use Rust 1.99.1 with `wasm32-unknown-unknown`, Node 26.13.0 with V8 14.6.202.34-node.40 and a target directory reserved for the audit. Set `CARGO_TARGET_DIR` to that directory.

```bash
cargo build --manifest-path docs/audits/harnesses/0.2.0/AUD-022/Cargo.toml \
  --target wasm32-unknown-unknown --release --locked --offline
node docs/audits/harnesses/0.2.0/AUD-022/wasm.mjs \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/spc_aud_022_checks.wasm"
```

The runner reports the engine and module SHA-256. It requires six successful buffer checks, four encoding and line checks, and eight fallback checks. The fallback checks call `Isolation::enter`, the stack and channel APIs, and all three worker start APIs, with both zero and maximum timeouts for `start_within`. A trap, wrong result or zero checks fails the run. The fixture covers the Rust module in Node. Native protections, browser integration and physical-memory erasure require separate evidence.
