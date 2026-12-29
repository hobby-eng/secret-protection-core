# Test coverage

The Linux x86-64 run on 2026-12-26 covered **93.65%** (18,207 of 19,441 measured source lines), 92.72% of the regions and 94.30% of the functions. All 516 checks that ran passed (361 unit tests, 9 checks of the API guide, 79 isolation checks, 25 secret-memory checks, 37 worker checks and 5 documentation tests).

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the source of version 0.5.0 as released on 2026-12-26, with two test threads. The SHA-256 of its measured input manifest is `3a9be5a2c2d119bf4da99026761a753e0904cd2450dee37bf621101c3e8436d6` (130 files), which names that source exactly. LLVM reported mismatched profile data for 12 functions. The isolation check that aborts a release build of `examples/abort_on_panic.rs` on a panic ran too, given that build in `SECRET_PROTECTION_CORE_ABORT_EXAMPLE`, as CI makes it in a step of its own.

## Scope and exclusions

The Linux x86-64 measurement includes unit tests for buffer bounds, guard pages, wiping, page permissions, protected stacks, isolation reports, the hidden input and the private screen. It also includes child processes started by three integration suites.

| Suite                                      | What it checks                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| [Isolation](../tests/isolation/main.rs)    | OS restrictions, thread scope, repeated entry, and the hidden input and private screen on a pseudo-terminal. |
| [Secret memory](../tests/secret_memory.rs) | Page locking, dump exclusion, fork behavior and allocation failures.                                         |
| [Worker](../tests/worker.rs)               | Process identity, startup checks, request and reply limits, and collection of the child after shutdown.      |

The nested PID-namespace check can report a skip if the host refuses `mlockall` or creation of a second PID namespace. A pass for the enclosing test alone does not establish that this branch ran: on Ubuntu, whose AppArmor refuses it, CI's step for the tests that need user namespaces does. [Skip conditions](../tests/isolation/linux/roles.rs)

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
| `src/awake.rs`                   |             4 |             10 |   40.00% |
| `src/channels.rs`                |           116 |            123 |   94.31% |
| `src/command.rs`                 |           200 |            207 |   96.62% |
| `src/compare.rs`                 |            20 |             20 |  100.00% |
| `src/display.rs`                 |           152 |            152 |  100.00% |
| `src/files.rs`                   |           737 |            797 |   92.47% |
| `src/files/filling.rs`           |           318 |            324 |   98.15% |
| `src/files/located.rs`           |            10 |             12 |   83.33% |
| `src/files/opened.rs`            |            52 |             60 |   86.67% |
| `src/files/options.rs`           |          1007 |           1027 |   98.05% |
| `src/files/reserved.rs`          |           393 |            417 |   94.24% |
| `src/input.rs`                   |           495 |            503 |   98.41% |
| `src/input/hidden.rs`            |            20 |             26 |   76.92% |
| `src/input/piped.rs`             |           177 |            183 |   96.72% |
| `src/input/state.rs`             |            13 |             19 |   68.42% |
| `src/input/whole.rs`             |            15 |             18 |   83.33% |
| `src/lib.rs`                     |            24 |             24 |  100.00% |
| `src/memory.rs`                  |           126 |            134 |   94.03% |
| `src/os.rs`                      |           172 |            197 |   87.31% |
| `src/os/allocator.rs`            |            52 |             54 |   96.30% |
| `src/os/files.rs`                |            86 |             90 |   95.56% |
| `src/os/files/place.rs`          |           872 |            891 |   97.87% |
| `src/os/files/removal.rs`        |           299 |            320 |   93.44% |
| `src/os/kept.rs`                 |           265 |            294 |   90.14% |
| `src/os/linux.rs`                |           716 |            737 |   97.15% |
| `src/os/linux/awake.rs`          |           143 |            165 |   86.67% |
| `src/os/linux/landlock_layer.rs` |            49 |             49 |  100.00% |
| `src/os/linux/mappings.rs`       |           113 |            115 |   98.26% |
| `src/os/linux/seccomp.rs`        |           269 |            272 |   98.90% |
| `src/os/linux/stack.rs`          |           408 |            423 |   96.45% |
| `src/os/registers.rs`            |           187 |            253 |   73.91% |
| `src/os/typed.rs`                |           183 |            185 |   98.92% |
| `src/os/unix.rs`                 |           510 |            560 |   91.07% |
| `src/os/unix/child.rs`           |           151 |            183 |   82.51% |
| `src/os/unix/forks.rs`           |            23 |             23 |  100.00% |
| `src/os/unix/front.rs`           |            82 |             83 |   98.80% |
| `src/os/unix/inherited.rs`       |            92 |            101 |   91.09% |
| `src/os/unix/input.rs`           |            43 |             46 |   93.48% |
| `src/os/unix/relay.rs`           |           286 |            315 |   90.79% |
| `src/os/unix/screen.rs`          |           608 |            702 |   86.61% |
| `src/os/unix/screen/aborting.rs` |            80 |             87 |   91.95% |
| `src/os/unix/signals.rs`         |           351 |            411 |   85.40% |
| `src/os/unix/stack.rs`           |           111 |            126 |   88.10% |
| `src/os/unix/terminal.rs`        |          1788 |           1905 |   93.86% |
| `src/os/unix/test_support.rs`    |           165 |            181 |   91.16% |
| `src/os/unix/worker.rs`          |           546 |            603 |   90.55% |
| `src/protect.rs`                 |           676 |            687 |   98.40% |
| `src/protect/closed.rs`          |           238 |            243 |   97.94% |
| `src/protect/folder.rs`          |           152 |            174 |   87.36% |
| `src/protect/options.rs`         |           190 |            190 |  100.00% |
| `src/protect/patience.rs`        |            32 |             32 |  100.00% |
| `src/protect/read.rs`            |           173 |            185 |   93.51% |
| `src/protect/strict.rs`          |           308 |            337 |   91.39% |
| `src/protect/text.rs`            |           128 |            130 |   98.46% |
| `src/protect/vec.rs`             |           229 |            267 |   85.77% |
| `src/screen.rs`                  |           572 |            642 |   89.10% |
| `src/session.rs`                 |            39 |             51 |   76.47% |
| `src/signals.rs`                 |           180 |            183 |   98.36% |
| `src/stack.rs`                   |           668 |            700 |   95.43% |
| `src/swap.rs`                    |          1049 |           1118 |   93.83% |
| `src/terminal_filter.rs`         |           461 |            476 |   96.85% |
| `src/window.rs`                  |            10 |             10 |  100.00% |
| `src/worker.rs`                  |           573 |            589 |   97.28% |
