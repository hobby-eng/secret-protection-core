# Harness of AUD-082

The scripts behind the full audit of `secret-protection-core` 0.5.0 at the commit `8203e2f33df136149e63c91e22b6c5de5903e34e`, Git tree `4f485a39efdd12deb8ab5578043c1edfe5db9e40`, which holds the fixes after AUD-081. The report is [AUD-082](../../../0.5.0.md#aud-082). They run on Linux x86-64 from the repository's root; all data is synthetic.

| Script | What it checks | Needs |
| --- | --- | --- |
| `tests.sh` | The suite in debug and release and with all features; stack and registers optimized; the build that aborts on a panic; the memory checks under lock limits of 0 to 64 KiB; the gated role while `hold_secretmem.py` holds secret memory; programs whose path is not UTF-8. `PART=suites` and `PART=limits` run one half | Rust 1.100.1, Python 3 with `memfd_secret` allowed |
| `named.sh` | That a check which leaves something out says so: the tests of files as root of a user namespace, the worker tests where other programs may attach, with and without `CI`, and the lock of all memory under a limit of nothing | `unshare`, `prlimit` |
| `drive.sh` | Saves on real volumes: `tests/open_volume.rs` on NTFS, and `tests/drive_taken_out.rs`, whose volume goes away during five saves and comes back, there and on a drive that Wine shows as FAT32 | ntfs-3g, cargo-zigbuild with zig, Wine with `WINEPREFIX` naming its folder, which has no drive X: |
| `path-fuse.sh`, `path_fuse.py` | Saves on a small FUSE file system that goes by paths: the library's tests of the saves with their folders on it, where seven must be the only ones that fail; and on one without access rights `tests/open_volume.rs`, and `tests/drive_taken_out.rs` while the folder it shows is taken away and brought back | `fusermount3`, Python 3.9 |
| `linux-32.sh` | Every test program for 32-bit Linux, run on the x86-64 host | cargo-zigbuild with zig, the 32-bit C library to run with |
| `wasm-wine.sh` | The WebAssembly checks in Node, and the Windows unit tests of the saves, the console, the capture and the worker under Wine, where five that need access lists, an AppContainer or a drive that goes away must be the only ones that fail | Node 26, cargo-zigbuild with zig, Wine; `WINE` names the command |
| `static.sh` | rustfmt on the three crates, dprint, Clippy with warnings denied on the host, on 13 targets and on the fuzz and WebAssembly crates, rustdoc on the host and the 13 targets, Rust 1.100.0, each feature alone | The targets of `rust-toolchain.toml`, dprint |
| `guide-examples.sh`, `guide-examples.py` | Every Rust example of README.md and the guides, type-checked with warnings denied, as a program of its own or as the test it is, for seven targets, the one of a fuzz build for x86-64 Linux alone; none is run. Where the guide says that a target does not have what an example uses, one on Windows and nine on WebAssembly, the compiler must say the same | The targets named in the script |
| `supply.sh` | cargo-deny and cargo-audit on the three lockfiles, cargo-semver-checks against 0.4.1, and the package's file list. `PART=lists` and `PART=api` run one half | Those tools and their cached databases |
| `asan.sh` | The command of `docs/audits/TARGETS.md` under AddressSanitizer, which leaves out 17 tests | `nightly-2026-12-19` with `rust-src` |
| `miri.sh` | Every unit test of the library, one process each, with strict provenance and tree borrows on x86-64 and on i686 and s390x, each up to `LIMIT` seconds; the audit used 90. `RESUME=1` goes on where a run stopped | The same nightly with Miri |
| `fuzz.sh` | Each of the 15 fuzz targets for 30 seconds, on a copy of the corpus | The same nightly, cargo-fuzz |
| `asm.sh`, `asm-read.py` | The release assembly of x86-64, i686 and ARM64: that the wipes write and keep their barrier, and that `equal_bytes` branches on lengths alone | Rust 1.100.1 with these targets |
| `package.sh` | The package made twice from the audited tree: it builds from its own files, both archives have the same bytes, and it holds no audit record and no path of the machine | Rust 1.100.1, the dependencies in Cargo's cache |

Run one, for example:

```sh
CARGO_BUILD_JOBS=2 docs/audits/harnesses/0.5.0/AUD-082/tests.sh
```

Every command goes through `run-command.sh`, which writes its log and a record of it to `docs/audits/AUD-082-evidence/`, or to the folder `EVIDENCE` names; git ignores both. A script prints one line for each command with its exit code and the hash of its log, and exits with 0 only where none failed.

Run them one after another. The kernel counts secret memory for the whole user, so two at once disturb the lock-limit checks, and a machine that pauses a run fails the tests that measure time.

## Probes

`probes/` holds the small programs that show the findings. `fixed_gap_race.rs` is compiled by `rustc` alone. The other Rust files need the library: make a Cargo project beside the repository that depends on it by path, with the feature `fault-injection`, and on `libc` and `zeroize`, and copy them to its `src/bin/`. The two patches go onto a copy of the tree with `git apply`.

| Finding | Probe | What it shows at the audited tree |
| --- | --- | --- |
| SEC001 | `safe_alias.rs` in a release build with `refuse.c`, built by `gcc -shared -fPIC -O1 -o refuse.so refuse.c`: `MALLOC_MMAP_THRESHOLD_=8192 LD_PRELOAD=./refuse.so safe_alias 262144 258048 1`, also with 262144 65536 and 16384 12288. `fixed_gap_race.rs 64 64` and `4 2` make the same calls without the library; `mremap_secret.py` tries the proposed ones | Most runs end by SIGSEGV, where `refuse.c` says in whose place the fault lies. The others end with 4, the secret holds the other thread's bytes, or with 3, an ordinary vector holds the secret's: 54, 4 and 2 of 60 here. Without `LD_PRELOAD` it ends with 0 |
| SEC002, FUN003 | `filter_forms.rs` | A worker's `CSI ?1049l` passes though it never entered a private screen. Colours and styles of 33 bytes or more and all with a colon are dropped |
| SEC003 | `moved_values.rs` in a release build | One whole value of 32, 64, 256 and 1,024 bytes stays on the stack after `from_vec`, none within `with_cleared_stack` |
| FUN002 | `guard_in_stack.rs` | With a guard of 16 KiB 4 of 260 children end by SIGSEGV; with the argument 4096 none |
| FUN004 | `background_reading.py` with the built `background_reading.rs`; as a control with `/usr/bin/stty -echo` | After SIGTERM and SIGCONT the reading is stopped by SIGTTOU again, also with the argument `handled`, whose work does not run; `stty` is ended by the SIGTERM |
| FUN005 | `isolation_again.rs` | The second report says `Refused` of the empty network, though the process has no interface but its own `lo` |
| FUN006, FUN007 | `drive_answers.patch`, then `cargo test --lib probe_ -- --nocapture --test-threads=1` | A folder that stays is answered `Ok(())`; a writer that empties the file itself gets `Io` in place of `LeftCopy` |
| FUN008 | `worker_end.rs plain` and `isolated`; `job_stop.py` with the built `job_stop.rs`, with and without `isolated` | `plain`: `end` answers `true` and the worker is gone. `isolated`: `false`, and it is still there. `suspend_now` stops both programs of the job without isolation and the caller alone after it |
| FUN009 | `own_numbers.patch`, then `path_fuse.py SHOWN MOUNT` and beside it `path_fuse.py SHOWN MOUNT numbers`, each time with `link_numbers.rs MOUNT` | With the word `numbers` four answers `Replaced` and the three files whole at their names; without it `Ok` each time. `fusermount3 -u MOUNT` ends the server |
| BLD001 | In a copy of the tree `.is_ok()` for the comparison with `pid:[4026531836]` in src/os/linux.rs, then `cargo test --test isolation` | The check of the PID namespace passes though every tracer is said to show |
| BLD002 | In a copy that takes Landlock for version 7: `abi >= 800` in `syncs` of src/os/linux/landlock_layer.rs, `all_threads(sync && syncs())` below it, and 7 from `landlock_abi` in tests/isolation/linux.rs. Then the other thread's `PR_SET_SECCOMP` taken out of tests/isolation/linux/threads.rs, or `let everywhere = false` in src/os/linux.rs | The roles say ok and nothing of what they left out |
| DOC005 | `worker_thread.rs`, then with the argument `all` | One thread before the worker and two with it; the whole process and the empty network are refused |

FUN001, BLD003 and the other texts were found by reading and have no probe.
