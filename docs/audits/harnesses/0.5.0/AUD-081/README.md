# Harness of AUD-081

The scripts behind the full audit of `secret-protection-core` 0.5.0 at the Git tree `772fd7e9f3c51994150041c13c6406fcdb93c08e`: the commit `6ac66b637736ed52e458b6fe994b292e4fa3ec9c` with the repairs after AUD-080, which were not committed yet. The report is [AUD-081](../../../0.5.0.md#aud-081). They run on Linux x86-64 from the repository's root; all data is synthetic.

| Script | What it checks | Needs |
| --- | --- | --- |
| `tests.sh` | The suite in debug and release and with all features; stack and registers optimized; the build that aborts on a panic; the memory checks under lock limits of 0 to 64 KiB; the gated role while `hold_secretmem.py` holds secret memory; programs whose path is not UTF-8. `PART=suites` and `PART=limits` run one half | Rust 1.100.1, Python 3 with `memfd_secret` allowed |
| `abort-role.py` | The one case that failed in `tests.sh` while the machine paused the job: 60 times by itself, then six times with a pause on purpose. About half a minute | The built isolation test, named as its argument |
| `linux-32.sh` | Every test program for 32-bit Linux, run on the x86-64 host | cargo-zigbuild with zig, the 32-bit C library to run with |
| `wasm-wine.sh` | The WebAssembly checks in Node, and the Windows unit tests of the saves, the console, the capture and the worker under Wine, where four that need access lists or an AppContainer must be the only ones that fail | Node 26, cargo-zigbuild with zig, Wine; `WINE` names the command |
| `static.sh` | rustfmt on the three crates, dprint, Clippy with warnings denied on the host, on 13 targets and on the fuzz and WebAssembly crates, rustdoc on the host and the 13 targets, Rust 1.100.0, each feature alone | The targets of `rust-toolchain.toml`, dprint |
| `supply.sh` | cargo-deny and cargo-audit on the three lockfiles, cargo-semver-checks against 0.4.1, and the package's file list. `PART=lists` and `PART=api` run one half | Those tools and their cached databases |
| `asan.sh` | The command of `docs/audits/TARGETS.md` under AddressSanitizer, which leaves out 17 tests | `nightly-2026-12-19` with `rust-src` |
| `miri.sh` | Every unit test of the library, one process each, with strict provenance and tree borrows on x86-64 and on i686 and s390x, each up to `LIMIT` seconds; the audit used 90. `RESUME=1` goes on where a run stopped | The same nightly with Miri |
| `fuzz.sh` | Each of the 15 fuzz targets for 30 seconds, on a copy of the corpus | The same nightly, cargo-fuzz |
| `asm.sh`, `asm-read.py` | The release assembly of x86-64, i686 and ARM64: that the wipes write and keep their barrier, and that `equal_bytes` branches on lengths alone | Rust 1.100.1 with these targets |
| `package.sh` | The package made twice from a clean clone of the tree that `TREE` names: it builds from its own files, both archives have the same bytes, and it holds no audit record and no path of the machine | Rust 1.100.1, the dependencies in Cargo's cache |
| `ci-logs.sh`, `ci-counts.py` | What each job of the CI run of `6ac66b6` really ran, and what it left out. Reads GitHub | `gh`, signed in |

Run one, for example:

```sh
CARGO_BUILD_JOBS=2 docs/audits/harnesses/0.5.0/AUD-081/tests.sh
```

Every command goes through `run-command.sh`, which writes its log and a record of it to `docs/audits/AUD-081-evidence/`, or to the folder `EVIDENCE` names; git ignores both. A script prints one line for each command with its exit code and the hash of its log, and exits with 0 only where none failed.

Run them one after another. The kernel counts secret memory for the whole user, so two at once disturb the lock-limit checks, and a machine that pauses a run fails the tests that measure time: three did here, and passed alone.

## Probes

`probes/` holds the small programs that show the findings. `folder_hang.rs` and `drive_gone.rs` need the library: make a Cargo project beside the repository that depends on it by path, `folder_hang.rs` on `libc` too, and copy the file to its `src/main.rs`. `exec_sigpipe.rs` is compiled by `rustc` alone.

| Finding | Probe | What it shows at the audited tree |
| --- | --- | --- |
| FUN001 | `drive_gone.rs`, built for Windows and started under Wine by `drive_gone.sh folder`, `fill` or `file`, whose first lines name its folders | The folder save and `fill` answer `Io` and `remove_left()` nothing, with the copy on the drive; the file save answers `LeftCopy` |
| FUN002 | `folder_hang.rs` with the name of a new scratch folder; `folder_open.py` | Calls that wait in the open, exit 1; after the repair none, exit 0 |
| FUN003 | `exec_sigpipe.rs` | SIGPIPE ignored before the failed `exec` and not after; ended by signal 13 |
| FUN004 | `lfs32.c`, compiled for 32-bit glibc | `openat` refuses to write at 2^31 - 1, `open64` does not |
| BLD001 | `unshare -r` with the built library tests and `--nocapture` | The tests pass and print nothing |
| BLD002 | In a copy of the tree `c"pidfd_spawn_"` for `c"pidfd_spawn"` in src/os/unix/child.rs, then `cargo test --test worker` and `--lib os::unix`; `MCL_ONFAULT` as the only flag in src/os/linux.rs, then `--test isolation` | Every check passes though the thing it names is broken |
| BLD003 | `unshare --user --map-current-user` with the built worker test | One `ok`, exit 0 |
| FUN006, DOC006 | tests/open_volume.rs on NTFS, which needs no root rights: `truncate -s 64M image`, `mkntfs -q -F image`, `ntfs-3g image folder`, then the test with `--ignored` and `SECRET_PROTECTION_CORE_OPEN_VOLUME` naming the folder | A file saved answers `LeftStagingLink`; `publish_folder` answers `Unsupported` where `try_folder` answered `Ok` |

FUN006 and DOC006 showed after the audit, while its fixes were checked. FUN005 and the other texts were found by reading and have no probe.
