# Harness of AUD-074

The scripts behind the release audit of `secret-protection-core` 0.5.0 at commit `da1b18fa9bac389be3e90bf18538ab2241204ffb`, and behind the checks of its fixes. The report is [AUD-074](../../../0.5.0.md#aud-074). They run on Linux x86-64 from the repository's root and need nothing beside the repository but the tools named here; all data is synthetic.

| Script | What it checks | Needs |
| --- | --- | --- |
| `tests.sh` | The suite in debug and release and with all features; stack and registers optimized; the build that aborts on a panic; the memory checks under lock limits of 0 to 64 KiB; the gated role while `hold_secretmem.py` holds secret memory; programs whose path is not UTF-8 | Rust 1.100.1, Python 3 with `memfd_secret` allowed |
| `static.sh` | rustfmt, dprint, Clippy with warnings denied on the host and 13 targets and on the fuzz and WebAssembly crates, rustdoc on four targets, Rust 1.100.0, each feature alone, and counts of lints beyond the crate's own | The targets of `rust-toolchain.toml`, dprint |
| `supply.sh` | cargo-deny and cargo-audit on the three lockfiles, cargo-semver-checks against 0.4.1, the package's file list | Those tools and their cached databases |
| `asan.sh` | The suite under AddressSanitizer, without the tests AGENTS.md leaves out | `nightly-2026-12-19` with `rust-src` |
| `miri.sh` | The unit tests of the modules changed since AUD-071 and of the comparison, one process each, in four forms; the forms after the first leave out the tests that met a call Miri does not model | The same nightly with Miri |
| `rustdoc-all.sh` | rustdoc with warnings denied on every target; not run in this audit | The targets of `rust-toolchain.toml` |

Run one, for example:

```sh
CARGO_BUILD_JOBS=2 docs/audits/harnesses/0.5.0/AUD-074/tests.sh
```

Every command goes through `run-command.sh`, which writes its log and a record of it to `docs/audits/AUD-074-evidence/`, or to the folder `EVIDENCE` names; git ignores both. A script prints one line for each command with its exit code and the hash of its log, then the number of failed commands, and exits with 0 only where none failed. `miri.sh` prints how many tests passed, met a call Miri does not model, or failed, and exits with 0 where some passed and none failed or showed undefined behaviour. With `RESUME=1` it goes on where an earlier run stopped.

Run them one after another. The kernel counts secret memory for the whole user, so two of them at once make the lock-limit checks report that they could not be checked, and a machine that pauses a run fails the tests that measure time.
