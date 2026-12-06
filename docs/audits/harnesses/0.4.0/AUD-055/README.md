# AUD-055 reproduction harnesses

These probes review commit `bb3cb50586f06e9c3e2965d11ca06eaf3fcee628` and use only synthetic bytes.

## `roster-overflow`

Build the library with `--cfg fuzzing`, then run this package on a 32-bit Linux target with the same flag. The input is only the four-byte `u32::MAX` roster count; no payload follows. `most` is `usize::MAX`, so the parser's own count check does not bound the multiplication first.

```sh
RUSTFLAGS="--cfg fuzzing" cargo +nightly-2026-12-06 miri run --locked --offline --target i686-unknown-linux-gnu -- roster-overflow
```

Miri avoids the host's 32-bit C-library linker requirement and reproduces the arithmetic overflow at `src/worker.rs:337`. A native `cargo run --target i686-unknown-linux-gnu` is an alternative where that linker exists.

A correct result is `PASS`: the parser returns an error instead of accepting the roster or panicking. On the audited 32-bit build, the multiplication `4 * count` overflows and the probe exits 1 with `FAIL: roster count arithmetic panicked on this target`. Windows x86-64 cannot overflow `usize` here; the affected evidence is the test-only 32-bit parser configuration.
