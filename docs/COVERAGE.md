# Test coverage

The Linux x86-64 run on 2026-12-30 covered **95.37%** (27,890 of 29,245 measured source lines), 94.28% of the regions and 96.19% of the functions. All 828 checks that ran passed (637 unit tests, 12 checks of the API guide, 92 isolation checks, 30 secret-memory checks, 38 worker checks, 14 checks of saving and 5 documentation tests).

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the source of version 0.5.0 as released on 2026-12-30, with two test threads. The SHA-256 of its measured input manifest is `badc53900e5edcf87befa8e6b5606030ea2c942652d3c9548ea9888698e00745` (172 files), which names that source exactly. LLVM reported no mismatched profile data. The run was in a control group without swap, so the worker check of a program's first steps left out its restart without swap. The isolation check that aborts a release build of `examples/abort_on_panic.rs` on a panic ran too, given that build in `SECRET_PROTECTION_CORE_ABORT_EXAMPLE`, as CI makes it in a step of its own.

## Scope and exclusions

The Linux x86-64 measurement includes unit tests for buffer bounds, guard pages, wiping, page permissions, protected stacks, isolation reports, the hidden input and the private screen. It also includes child processes started by three integration suites.

| Suite                                      | What it checks                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| [Isolation](../tests/isolation/main.rs)    | OS restrictions, thread scope, repeated entry, and the hidden input and private screen on a pseudo-terminal. |
| [Secret memory](../tests/secret_memory.rs) | Page locking, dump exclusion, fork behavior and allocation failures.                                         |
| [Worker](../tests/worker.rs)               | Process identity, startup checks, request and reply limits, and collection of the child after shutdown.      |

The nested PID-namespace check can report a skip if the host refuses `mlockall` or creation of a second PID namespace. A pass for the enclosing test alone does not establish that this branch ran: on Ubuntu, whose AppArmor refuses it, CI's step for the tests that need user namespaces does. [Skip conditions](../tests/isolation/linux/roles.rs)

The percentage counts library source lines compiled for Linux x86-64, and with them the unit tests, which stand in the same folder. Integration test source files and code specific to other platforms are outside the denominator. Some uncovered lines handle Linux errors or alternative C library implementations.

CI also runs tests on Linux ARM64, macOS on Apple silicon and on Intel, Windows on x86-64 with the MSVC toolchain, linked with `/CETCOMPAT`, and the GNU toolchain and on ARM64, WebAssembly in Node, and, as a test rather than a supported platform, 32-bit x86 Linux. iOS runs in a simulator and Android in an emulator of an x86-64 device; ARM64 Android and iOS devices and 32-bit ARM Linux get compile-time checks with Clippy. The native macOS run at `e7b0d38` verified that the library collected a worker after the shutdown deadline. [CI configuration](../.github/workflows/ci.yml) · [Native run](https://github.com/hobby-eng/secret-protection-core/actions/runs/43745920704)

## Reproduce on Linux

From the repository root, in bash, with the pinned toolchain.

```sh
mkdir -p target
cargo build --locked --offline --release --example abort_on_panic
export SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$PWD/target/release/examples/abort_on_panic"
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/target/coverage.XXXXXXXX")"
export CARGO_LLVM_COV_TARGET_DIR="$CARGO_TARGET_DIR"
source <(cargo llvm-cov show-env --sh)
export RUSTFLAGS="-C llvm-args=-runtime-counter-relocation"
export LLVM_PROFILE_FILE="$CARGO_TARGET_DIR/spc-%p%c.profraw"
export RUST_TEST_THREADS=2
cargo test --locked --offline
cargo llvm-cov report --summary-only
```

`%p` gives each process its own profile. `%c` enables continuous profiling, so child processes can record counters after isolation removes their permission to open files. An exit-only profile can miss those executions. With `%c` each process maps its profile file shared and writable, which the channel check rightly names: the `shared-memory` check leaves that mapping out in a measured build.

For the source fingerprint, hash each Rust file under `src/` and `tests/`, plus `Cargo.toml`, `Cargo.lock` and `rust-toolchain.toml`. Sort by repository-relative path in byte order. Hash the resulting manifest of lowercase SHA-256 digests, two spaces, the path, and a newline per entry. In a clean checkout of the measured commit:

```sh
git ls-files -- 'src/*.rs' 'tests/*.rs' Cargo.toml Cargo.lock rust-toolchain.toml | LC_ALL=C sort | xargs sha256sum | sha256sum
```

## Coverage by source file

| File                                              | Covered lines | Measured lines | Coverage |
| ------------------------------------------------- | ------------: | -------------: | -------: |
| `src/awake.rs`                                    |             4 |             10 |   40.00% |
| `src/channels.rs`                                 |           116 |            123 |   94.31% |
| `src/command.rs`                                  |           200 |            207 |   96.62% |
| `src/compare.rs`                                  |            20 |             20 |  100.00% |
| `src/display.rs`                                  |           152 |            152 |  100.00% |
| `src/files.rs`                                    |          1019 |           1048 |   97.23% |
| `src/files/filling.rs`                            |           463 |            471 |   98.30% |
| `src/files/located.rs`                            |            10 |             12 |   83.33% |
| `src/files/opened.rs`                             |            52 |             62 |   83.87% |
| `src/files/options.rs`                            |          2254 |           2304 |   97.83% |
| `src/files/reserved.rs`                           |           530 |            566 |   93.64% |
| `src/files/states.rs`                             |           345 |            351 |   98.29% |
| `src/files/under_another_name.rs`                 |           547 |            560 |   97.68% |
| `src/files/under_another_name/one_fault.rs`       |           243 |            245 |   99.18% |
| `src/files/under_another_name/sequences.rs`       |           498 |            506 |   98.42% |
| `src/files/under_another_name/without_numbers.rs` |           254 |            255 |   99.61% |
| `src/input.rs`                                    |           589 |            593 |   99.33% |
| `src/input/hidden.rs`                             |            23 |             26 |   88.46% |
| `src/input/keys.rs`                               |           117 |            120 |   97.50% |
| `src/input/on_a_terminal.rs`                      |            99 |            100 |   99.00% |
| `src/input/piped.rs`                              |           199 |            205 |   97.07% |
| `src/input/state.rs`                              |            13 |             19 |   68.42% |
| `src/input/whole.rs`                              |            15 |             18 |   83.33% |
| `src/lib.rs`                                      |            33 |             35 |   94.29% |
| `src/memory.rs`                                   |           285 |            300 |   95.00% |
| `src/os.rs`                                       |           176 |            207 |   85.02% |
| `src/os/allocator.rs`                             |            60 |             63 |   95.24% |
| `src/os/claim.rs`                                 |            59 |             59 |  100.00% |
| `src/os/files.rs`                                 |           133 |            137 |   97.08% |
| `src/os/files/drive.rs`                           |           197 |            203 |   97.04% |
| `src/os/files/mark.rs`                            |           751 |            781 |   96.16% |
| `src/os/files/mount.rs`                           |           137 |            137 |  100.00% |
| `src/os/files/place.rs`                           |          1697 |           1720 |   98.66% |
| `src/os/files/place/known.rs`                     |            57 |             57 |  100.00% |
| `src/os/files/place/left.rs`                      |           178 |            179 |   99.44% |
| `src/os/files/place/states.rs`                    |           471 |            475 |   99.16% |
| `src/os/files/place/within.rs`                    |            94 |             95 |   98.95% |
| `src/os/files/removal.rs`                         |           628 |            640 |   98.12% |
| `src/os/kept.rs`                                  |           289 |            328 |   88.11% |
| `src/os/linux.rs`                                 |           775 |            797 |   97.24% |
| `src/os/linux/awake.rs`                           |           250 |            267 |   93.63% |
| `src/os/linux/landlock_layer.rs`                  |            51 |             51 |  100.00% |
| `src/os/linux/mappings.rs`                        |           113 |            115 |   98.26% |
| `src/os/linux/seccomp.rs`                         |           269 |            272 |   98.90% |
| `src/os/linux/stack.rs`                           |           452 |            467 |   96.79% |
| `src/os/registers.rs`                             |           187 |            253 |   73.91% |
| `src/os/typed.rs`                                 |           181 |            183 |   98.91% |
| `src/os/unix.rs`                                  |           449 |            498 |   90.16% |
| `src/os/unix/child.rs`                            |           155 |            183 |   84.70% |
| `src/os/unix/forks.rs`                            |            23 |             23 |  100.00% |
| `src/os/unix/front.rs`                            |           163 |            181 |   90.06% |
| `src/os/unix/inherited.rs`                        |            92 |            101 |   91.09% |
| `src/os/unix/input.rs`                            |            99 |            102 |   97.06% |
| `src/os/unix/job.rs`                              |           171 |            174 |   98.28% |
| `src/os/unix/relay.rs`                            |           344 |            377 |   91.25% |
| `src/os/unix/root.rs`                             |           132 |            144 |   91.67% |
| `src/os/unix/screen.rs`                           |           617 |            713 |   86.54% |
| `src/os/unix/screen/aborting.rs`                  |            80 |             88 |   90.91% |
| `src/os/unix/signals.rs`                          |           554 |            606 |   91.42% |
| `src/os/unix/stack.rs`                            |           114 |            128 |   89.06% |
| `src/os/unix/terminal.rs`                         |          2180 |           2290 |   95.20% |
| `src/os/unix/test_support.rs`                     |           380 |            410 |   92.68% |
| `src/os/unix/worker.rs`                           |           591 |            642 |   92.06% |
| `src/os/word.rs`                                  |            80 |             88 |   90.91% |
| `src/protect.rs`                                  |           683 |            696 |   98.13% |
| `src/protect/closed.rs`                           |           238 |            243 |   97.94% |
| `src/protect/folder.rs`                           |           160 |            183 |   87.43% |
| `src/protect/options.rs`                          |           190 |            190 |  100.00% |
| `src/protect/patience.rs`                         |            32 |             32 |  100.00% |
| `src/protect/read.rs`                             |           173 |            185 |   93.51% |
| `src/protect/strict.rs`                           |           485 |            521 |   93.09% |
| `src/protect/text.rs`                             |           128 |            130 |   98.46% |
| `src/protect/vec.rs`                              |           227 |            265 |   85.66% |
| `src/screen.rs`                                   |           746 |            795 |   93.84% |
| `src/session.rs`                                  |            49 |             58 |   84.48% |
| `src/signals.rs`                                  |           227 |            230 |   98.70% |
| `src/stack.rs`                                    |           718 |            752 |   95.48% |
| `src/swap.rs`                                     |          1203 |           1269 |   94.80% |
| `src/terminal_filter.rs`                          |           511 |            527 |   96.96% |
| `src/window.rs`                                   |            10 |             10 |  100.00% |
| `src/worker.rs`                                   |           601 |            617 |   97.41% |
