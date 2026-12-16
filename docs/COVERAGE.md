# Test coverage

The Linux x86-64 run on 2026-12-07 covered **90.74%** (11,266 of 12,416 measured source lines), 90.14% of the regions and 92.21% of the functions. All 313 checks that ran passed (210 unit tests, 56 isolation checks, 17 secret-memory checks, 25 worker checks and 5 documentation tests).

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the source of version 0.4.1, with two test threads. The SHA-256 of its measured input manifest is `e3f651da294e47c8b95ce6e9138f0c744e39eb502cd119e289c08bdf776c28ed` (87 files), which names that source exactly. LLVM reported mismatched profile data for 4 functions. The isolation check that aborts a release build of `examples/abort_on_panic.rs` on a panic ran too, given that build in `SECRET_PROTECTION_CORE_ABORT_EXAMPLE`, as CI makes it in a step of its own.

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
| `src/channels.rs`                |            54 |             61 |   88.52% |
| `src/command.rs`                 |           103 |            108 |   95.37% |
| `src/display.rs`                 |           152 |            152 |  100.00% |
| `src/files.rs`                   |           426 |            493 |   86.41% |
| `src/input.rs`                   |           470 |            480 |   97.92% |
| `src/input/hidden.rs`            |            16 |             26 |   61.54% |
| `src/input/piped.rs`             |           154 |            160 |   96.25% |
| `src/input/state.rs`             |             0 |              9 |    0.00% |
| `src/memory.rs`                  |            87 |             91 |   95.60% |
| `src/os.rs`                      |           150 |            175 |   85.71% |
| `src/os/allocator.rs`            |            52 |             54 |   96.30% |
| `src/os/files.rs`                |            48 |             79 |   60.76% |
| `src/os/files/place.rs`          |           322 |            358 |   89.94% |
| `src/os/kept.rs`                 |            46 |             50 |   92.00% |
| `src/os/linux.rs`                |           633 |            658 |   96.20% |
| `src/os/linux/awake.rs`          |            74 |            102 |   72.55% |
| `src/os/linux/landlock_layer.rs` |            49 |             49 |  100.00% |
| `src/os/linux/mappings.rs`       |            83 |             84 |   98.81% |
| `src/os/linux/seccomp.rs`        |           269 |            272 |   98.90% |
| `src/os/linux/stack.rs`          |           333 |            351 |   94.87% |
| `src/os/registers.rs`            |           176 |            242 |   72.73% |
| `src/os/typed.rs`                |           167 |            170 |   98.24% |
| `src/os/unix.rs`                 |           470 |            526 |   89.35% |
| `src/os/unix/child.rs`           |           127 |            155 |   81.94% |
| `src/os/unix/forks.rs`           |            23 |             23 |  100.00% |
| `src/os/unix/inherited.rs`       |            89 |             98 |   90.82% |
| `src/os/unix/relay.rs`           |           278 |            313 |   88.82% |
| `src/os/unix/screen.rs`          |           542 |            641 |   84.56% |
| `src/os/unix/signals.rs`         |           231 |            315 |   73.33% |
| `src/os/unix/terminal.rs`        |          1187 |           1328 |   89.38% |
| `src/os/unix/worker.rs`          |           360 |            415 |   86.75% |
| `src/protect.rs`                 |           633 |            639 |   99.06% |
| `src/protect/closed.rs`          |           205 |            211 |   97.16% |
| `src/protect/folder.rs`          |           134 |            161 |   83.23% |
| `src/protect/options.rs`         |           172 |            172 |  100.00% |
| `src/protect/patience.rs`        |            32 |             32 |  100.00% |
| `src/protect/read.rs`            |           110 |            122 |   90.16% |
| `src/protect/strict.rs`          |           274 |            293 |   93.52% |
| `src/protect/vec.rs`             |           230 |            258 |   89.15% |
| `src/screen.rs`                  |           475 |            525 |   90.48% |
| `src/signals.rs`                 |            93 |            104 |   89.42% |
| `src/stack.rs`                   |           425 |            444 |   95.72% |
| `src/swap.rs`                    |           631 |            685 |   92.12% |
| `src/terminal_filter.rs`         |           316 |            327 |   96.64% |
| `src/worker.rs`                  |           365 |            395 |   92.41% |
