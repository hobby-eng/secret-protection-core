# AUD-046 reproduction harnesses

The probes of [AUD-046](../../../0.4.0.md#aud-046), Kimi Code's audit of 0.4.0.

These probes review commit `496095606e0bfdc63bee58294b24b17982407a67` and use only synthetic bytes. Run from this directory through `run-capped`:

```sh
cargo run --quiet -- publish-panic
cargo run --quiet -- filter-panic
```

A secure `publish-panic` run prints `PASS` and exits 0: a panicking writer must not leave its staged file or folder behind. The current defect produces `FAIL` when a staged object remains; the probe then calls `remove_left` so its temporary directory is clean.

A secure `filter-panic` run prints `PASS` and exits 0 with one callback invocation. The current defect invokes the callback again from unwinding `Drop` for the same buffered piece and prints `FAIL`.
