# Harness of AUD-075

The scripts behind the release audit of `secret-protection-core` 0.5.0 at commit `f80b51f5e5b9a6c83a5829c771ada18e0c815b63`. The report is [AUD-075](../../../0.5.0.md#aud-075). They run on Linux x86-64 from the repository's root; all data is synthetic.

| Script | What it checks | Needs |
| --- | --- | --- |
| `tests.sh` | The suite in debug and release and with all features; stack and registers optimized; the build that aborts on a panic; the memory checks under lock limits of 0 to 64 KiB; the gated role while `hold_secretmem.py` holds secret memory; programs whose path is not UTF-8. `PART=suites` and `PART=limits` run one half | Rust 1.100.1, Python 3 with `memfd_secret` allowed |
| `static.sh` | rustfmt on the three crates, dprint, Clippy with warnings denied on the host, on 13 targets and on the fuzz and WebAssembly crates, rustdoc on the host and the 13 targets, Rust 1.100.0, each feature alone, and counts of lints beyond the crate's own | The targets of `rust-toolchain.toml`, dprint |
| `supply.sh` | cargo-deny and cargo-audit on the three lockfiles, cargo-semver-checks against 0.4.1, once as Cargo counts the step from 0.4 to 0.5 and once as a minor step, which is read and not enforced, and the package's file list. `PART=lists` leaves out the comparison of the API, `PART=api` runs it alone | Those tools and their cached databases |
| `asan.sh` | The command of `docs/audits/TARGETS.md` under AddressSanitizer, which leaves out 17 tests, then the isolation program without the one check that fails there (AUD-075-BLD001). `ONLY=isolation` runs the second alone. It exits with 0 where nothing else failed and no memory fault was reported | `nightly-2026-12-19` with `rust-src` |
| `miri.sh` | Every unit test of the library, one process each on x86-64 with strict provenance and 300 seconds of processor time, then with tree borrows and on i686 and s390x without the ignored tests and those that met a call Miri does not model or that limit | The same nightly with Miri |
| `fuzz.sh` | Each of the 15 fuzz targets for 90 seconds, on a copy of the corpus | The same nightly, cargo-fuzz |
| `asm.sh`, `asm-read.py` | The release assembly of x86-64, i686 and ARM64: that the wipes write and keep their barrier, and that `equal_bytes` branches on lengths alone | Rust 1.100.1 with these targets |
| `package.sh` | The package made twice from a clean clone: it builds from its own files, both archives have the same bytes, and it holds no audit record and no path of the machine | Rust 1.100.1, the dependencies in Cargo's cache |
| `ci-logs.sh`, `ci-counts.py` | What each job of the CI run really ran, from its log, and what it left out. Reads GitHub | `gh`, signed in |

Run one, for example:

```sh
CARGO_BUILD_JOBS=2 docs/audits/harnesses/0.5.0/AUD-075/tests.sh
```

Every command goes through `run-command.sh`, which writes its log and a record of it to `docs/audits/AUD-075-evidence/`, or to the folder `EVIDENCE` names; git ignores both. A script prints one line for each command with its exit code and the hash of its log, then the number of failed commands, and exits with 0 only where none failed. `miri.sh` prints how many tests passed, met a call Miri does not model, or failed, and exits with 0 where some passed and none failed or showed undefined behaviour. With `RESUME=1` it goes on where an earlier run stopped. `fuzz.sh`, `tests.sh` and `asm.sh` put what they build aside into the workspace's `tmp/spc-aud075/`, beside the repository.

Run them one after another. The kernel counts secret memory for the whole user, so two of them at once make the lock-limit checks report that they could not be checked, and a machine that pauses a run fails the tests that measure time.

## Probes

`probes/` holds the small programs that show the findings. Each names its use in its first lines. They need the library of the reviewed commit: make a Cargo project beside the repository that depends on it by path and on `libc`, and copy the `.rs` files into its `src/bin/`. The Python files beside them open a pseudo-terminal and start the program named.

| Finding | Probe | At `f80b51f` |
| --- | --- | --- |
| SEC001 | `abort_screen.rs` with `on_a_terminal.py`, `echo_after.rs` with `echo_after.py` | Overflow on a protected stack: ended by SIGSEGV, screen up, echo off |
| SEC004 | `hook_order.py`, `late_hook.rs` | The program's hook runs alone where it was set second |
| SEC005 | `c_heap.rs` | 0 of 4,032 bytes left after Rust's free, all after C's |
| FUN001 | `suspend_threads.rs`, `suspend_loop.rs` with `suspend_loop.py`; `stop_fix.rs` for the proposed order | On a second thread 0 stops of 200 |
| FUN002 | `keep_awake_ctrl_c.rs` with `keep_awake_ctrl_c.py` | The hold is gone after the key |
| API001, BLD002 | `wasm-new-functions/`, `wasm_run.mjs` | `a_folder_tried` traps, seven groups return 1 |
| API003 | `kept_terminal.rs`; `waking_pipe.rs` for macOS | Refused with a terminal at descriptor 3 |
| API004 | `open_folder.rs`, for Windows | Not run there |
| BLD003 | `without_landlock.py` with the isolation test program | Two checks FAILED |
| ARC001 | `run.sh` with `filter` or `editor` | The targets fail for none of twelve planted defects |
| DOC007, DOC010 | `examples.py`, `tables.py` | One example does not compile for Windows; `OpenFileError` is missing |
| DOC008 | `closed_input.rs` | `open: Ok; read: Ok(0)` with the input closed |
| DOC011 | `nohup.rs` under `nohup` | `recorded Hangup` with the install, not without it |
| The fixes, `1aac7b5` | `fork_from_stack.rs` | A program that `detach_from_terminal` set up ends by SIGSEGV while a protected stack is in use |

`run.sh` also measures what the clearing of a stack leaves (`clearing`) and holds the filter to a model (`model`).
