# KIMI-AUD-079 harnesses

These programs reproduce the Unix cleanup race from AUD-079-FUN001 at reviewed commit `22375f471d51fcc6784c59126030a2bb5bbb6200`. They use only synthetic filenames and contents. No library source is changed.

`cleanup_client.rs` calls the public `new_private_file` under `umask 0700`, so the newly created file fails its privacy check. `cleanup_preload.rs` is a Linux `LD_PRELOAD` scheduler: when the library calls `unlink` for cleanup, it renames the original file, writes a nonempty replacement at the same path, and then invokes the real `unlink`. The client proves that the original still exists while the replacement was removed.

Run from the repository root on Linux with Rust 1.100.1:

```sh
cargo build --locked --lib --target-dir target/kimi-aud079 --message-format json \
  > target/kimi-aud079-build.json
python3 -IB docs/audits/harnesses/0.5.0/KIMI-AUD-079/compile.py \
  target/kimi-aud079-build.json
rustc --edition=2024 --crate-type cdylib \
  docs/audits/harnesses/0.5.0/KIMI-AUD-079/cleanup_preload.rs \
  -o target/kimi-aud079-cleanup-preload.so
root=$(mktemp -d "$PWD/target/kimi-aud079-race-XXXXXXXX")
umask 0700
LD_PRELOAD="$PWD/target/kimi-aud079-cleanup-preload.so" \
RACE_TARGET="$root/published" \
RACE_ORIGINAL="$root/original" \
RACE_MARK="$root/replacement-written" \
  target/kimi-aud079-cleanup-client
```

Expected output and exit code on the reviewed snapshot:

```text
replacement_written=true, original_preserved=true, replacement_removed=true
```

Exit code is 0 when the defect is reproduced. The interposer is test-only and must not be used in a release process. `LD_PRELOAD` controls the scheduling point; it does not replace or patch the audited library.
