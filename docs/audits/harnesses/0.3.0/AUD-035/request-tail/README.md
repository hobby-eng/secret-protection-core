# AUD-035 request-buffer probe

This probe belongs to AUD-035 and reviews commit `96e4fdb9a6ede3b6236a05aebf01f4d485c99782`. It uses only fixed synthetic bytes and no machine-specific input.

`request-tail` starts the same executable as a worker through the public `Worker` and `serve` APIs. The worker first receives a 32-byte marker and then a one-byte request. During the second callback it reads the still-live, initialized request allocation, avoiding an out-of-bounds access. The reviewed revision exits 0 because the first request was zeroized in full after its callback. A regression that leaves the marker's tail after the shorter request exits 1.

From the repository root on Linux, with the pinned toolchain and an audit-owned target directory:

```bash
export CARGO_TARGET_DIR=/home/user/Documents/bip_tools/tmp/secret-protection-core-aud-035-harness-target
cargo run --manifest-path docs/audits/harnesses/0.3.0/AUD-035/request-tail/Cargo.toml \
  --locked --offline
```

Expected output on `96e4fdb`: `OK: no previous request bytes remain after the shorter request`, exit 0. The Linux worker prerequisites documented by the crate must hold.
