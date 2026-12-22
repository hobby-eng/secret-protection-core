# Test coverage

The Linux x86-64 run on 2026-12-22 covered **91.44%** (12,459 of 13,626 measured source lines), 90.83% of the regions and 93.28% of the functions. All 369 checks that ran passed (245 unit tests, 3 checks of the API guide, 61 isolation checks, 23 secret-memory checks, 32 worker checks and 5 documentation tests).

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the source of version 0.5.0, with two test threads. The SHA-256 of its measured input manifest is `df9ed82378535fe86d6de760dd89ef2eafda8a8612251897216733b20b65afe3` (102 files), which names that source exactly. LLVM reported mismatched profile data for 8 functions. The isolation check that aborts a release build of `examples/abort_on_panic.rs` on a panic ran too, given that build in `SECRET_PROTECTION_CORE_ABORT_EXAMPLE`, as CI makes it in a step of its own.

## Scope and exclusions

The Linux x86-64 measurement includes unit tests for buffer bounds, guard pages, wiping, page permissions, protected stacks, isolation reports, the hidden input and the private screen. It also includes child processes started by three integration suites.

| Suite                                      | What it checks                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| [Isolation](../tests/isolation/main.rs)    | OS restrictions, thread scope, repeated entry, and the hidden input and private screen on a pseudo-terminal. |
| [Secret memory](../tests/secret_memory.rs) | Page locking, dump exclusion, fork behavior and allocation failures.                                         |
| [Worker](../tests/worker.rs)               | Process identity, startup checks, request and reply limits, and collection of the child after shutdown.      |

The nested PID-namespace check can report a skip if the host refuses `mlockall` or creation of a second PID namespace. A pass for the enclosing test alone does not establish that this branch ran. [Skip conditions](../tests/isolation/linux/roles.rs)

The percentage counts library source lines compiled for Linux x86-64. Integration test source files and code specific to other platforms are outside the denominator. Some uncovered lines handle Linux errors or alternative C library implementations.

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

| File                             | Covered lines | Measured lines | Coverage |
| -------------------------------- | ------------: | -------------: | -------: |
| `src/awake.rs`                   |             0 |             10 |    0.00% |
| `src/channels.rs`                |            75 |             82 |   91.46% |
| `src/command.rs`                 |           188 |            195 |   96.41% |
| `src/compare.rs`                 |            20 |             20 |  100.00% |
| `src/display.rs`                 |           152 |            152 |  100.00% |
| `src/files.rs`                   |           453 |            513 |   88.30% |
| `src/input.rs`                   |           470 |            480 |   97.92% |
| `src/input/hidden.rs`            |            16 |             26 |   61.54% |
| `src/input/piped.rs`             |           168 |            174 |   96.55% |
| `src/input/state.rs`             |             0 |              9 |    0.00% |
| `src/lib.rs`                     |            24 |             24 |  100.00% |
| `src/memory.rs`                  |            87 |             91 |   95.60% |
| `src/os.rs`                      |           154 |            179 |   86.03% |
| `src/os/allocator.rs`            |            52 |             54 |   96.30% |
| `src/os/files.rs`                |            69 |             85 |   81.18% |
| `src/os/files/place.rs`          |           321 |            363 |   88.43% |
| `src/os/kept.rs`                 |           239 |            268 |   89.18% |
| `src/os/linux.rs`                |           683 |            706 |   96.74% |
| `src/os/linux/awake.rs`          |            77 |            105 |   73.33% |
| `src/os/linux/landlock_layer.rs` |            49 |             49 |  100.00% |
| `src/os/linux/mappings.rs`       |           113 |            115 |   98.26% |
| `src/os/linux/seccomp.rs`        |           269 |            272 |   98.90% |
| `src/os/linux/stack.rs`          |           333 |            351 |   94.87% |
| `src/os/registers.rs`            |           187 |            253 |   73.91% |
| `src/os/typed.rs`                |           167 |            170 |   98.24% |
| `src/os/unix.rs`                 |           528 |            589 |   89.64% |
| `src/os/unix/child.rs`           |           127 |            155 |   81.94% |
| `src/os/unix/forks.rs`           |            23 |             23 |  100.00% |
| `src/os/unix/inherited.rs`       |            91 |            100 |   91.00% |
| `src/os/unix/relay.rs`           |           280 |            315 |   88.89% |
| `src/os/unix/screen.rs`          |           548 |            642 |   85.36% |
| `src/os/unix/signals.rs`         |           231 |            314 |   73.57% |
| `src/os/unix/terminal.rs`        |          1202 |           1343 |   89.50% |
| `src/os/unix/test_support.rs`    |           105 |            108 |   97.22% |
| `src/os/unix/worker.rs`          |           474 |            529 |   89.60% |
| `src/protect.rs`                 |           660 |            668 |   98.80% |
| `src/protect/closed.rs`          |           207 |            213 |   97.18% |
| `src/protect/folder.rs`          |           133 |            160 |   83.12% |
| `src/protect/options.rs`         |           190 |            190 |  100.00% |
| `src/protect/patience.rs`        |            32 |             32 |  100.00% |
| `src/protect/read.rs`            |           127 |            139 |   91.37% |
| `src/protect/strict.rs`          |           308 |            337 |   91.39% |
| `src/protect/vec.rs`             |           231 |            260 |   88.85% |
| `src/screen.rs`                  |           478 |            525 |   91.05% |
| `src/signals.rs`                 |            93 |            104 |   89.42% |
| `src/stack.rs`                   |           425 |            444 |   95.72% |
| `src/swap.rs`                    |           774 |            836 |   92.58% |
| `src/terminal_filter.rs`         |           330 |            342 |   96.49% |
| `src/window.rs`                  |            10 |             10 |  100.00% |
| `src/worker.rs`                  |           486 |            502 |   96.81% |
