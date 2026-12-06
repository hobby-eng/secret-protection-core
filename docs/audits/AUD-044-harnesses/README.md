# AUD-044 security probes

These commands belong to AUD-044 and review commit `2ffda41752321e7e5c9fea10c1ebfdcf6b8d800e`. They use synthetic processes and signal 0 only. Run from this directory through `run-capped` on Linux x86-64 or AArch64.

```sh
cargo run --quiet -- pidfd-signal
```

`pidfd-signal` opens a pidfd for a synthetic `sleep` child, duplicates it to the calling process's numeric PID, and disables Landlock with a foreign seccomp filter so that only the crate's self-signal rule can refuse the call. The expected result is `PASS: pidfd_send_signal was refused with EACCES`, exit 0. A `FAIL` line with exit 1 would demonstrate a descriptor-number bypass. AUD-044 observed the expected pass on Linux x86-64. Signal 0 changes no target state.
