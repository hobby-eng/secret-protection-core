# Test coverage

The Linux x86-64 run on 2026-11-30 covered **93.16%** (7,478 of 8,027 measured source lines), 93.21% of the regions and 93.80% of the functions. All 228 checks that ran passed (136 unit tests, 52 isolation checks, 11 secret-memory checks, 25 worker checks and 4 documentation tests).

## Measurement

Rust 1.99.1 and cargo-llvm-cov 0.9.1 measured the source of version 0.3.1, with two test threads. The SHA-256 of its measured input manifest is `999ea639109d1575640ac68aa0df30cbfd5a0aeab2519c1810ad3088d2b5a22c` (56 files), which names that source exactly. The run reported no profile mismatches. One isolation check did not run: the one that aborts a release build of `examples/abort_on_panic.rs` on a panic needs that build (`SECRET_PROTECTION_CORE_ABORT_EXAMPLE`), which CI makes and runs in a step of its own.

## Scope and exclusions

The Linux x86-64 measurement includes unit tests for buffer bounds, guard pages, wiping, page permissions, protected stacks, isolation reports, the hidden input and the private screen. It also includes child processes started by three integration suites.

| Suite                                      | What it checks                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| [Isolation](../tests/isolation/main.rs)    | OS restrictions, thread scope, repeated entry, and the hidden input and private screen on a pseudo-terminal. |
| [Secret memory](../tests/secret_memory.rs) | Page locking, dump exclusion, fork behavior and allocation failures.                                         |
| [Worker](../tests/worker.rs)               | Process identity, startup checks, request and reply limits, and collection of the child after shutdown.      |

The nested PID-namespace check can report a skip if the host refuses `mlockall` or creation of a second PID namespace. A pass for the enclosing test alone does not establish that this branch ran. [Skip conditions](../tests/isolation/linux/roles.rs)

The percentage counts library source lines compiled for Linux x86-64. Integration test source files and code specific to other platforms are outside the denominator. Some uncovered lines handle Linux errors or alternative C library implementations.

CI also runs tests on Linux ARM64, macOS on Apple silicon and on Intel, Windows with the MSVC and the GNU toolchain, WebAssembly in Node, and, as a test rather than a supported platform, 32-bit x86 Linux. Android, iOS and 32-bit ARM Linux get compile-time checks with Clippy. The native macOS run at `e7b0d38` verified that the library collected a worker after the shutdown deadline. [CI configuration](../.github/workflows/ci.yml) · [Native run](https://github.com/hobby-eng/secret-protection-core/actions/runs/43745920704)

## Reproduce on Linux

From the repository root, in bash, with the pinned toolchain.

```sh
mkdir -p target
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/target/coverage.XXXXXXXX")"
export CARGO_LLVM_COV_TARGET_DIR="$CARGO_TARGET_DIR"
source <(cargo llvm-cov show-env --sh)
export RUSTFLAGS="-C llvm-args=-runtime-counter-relocation"
export LLVM_PROFILE_FILE="$CARGO_TARGET_DIR/spc-%p%c.profraw"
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
| `src/channels.rs`                |            57 |             65 |   87.69% |
| `src/display.rs`                 |            36 |             36 |  100.00% |
| `src/input.rs`                   |           377 |            382 |   98.69% |
| `src/input/hidden.rs`            |            14 |             24 |   58.33% |
| `src/input/piped.rs`             |           108 |            113 |   95.58% |
| `src/os.rs`                      |           112 |            118 |   94.92% |
| `src/os/allocator.rs`            |            58 |             58 |  100.00% |
| `src/os/linux.rs`                |           617 |            640 |   96.41% |
| `src/os/linux/landlock_layer.rs` |            49 |             49 |  100.00% |
| `src/os/linux/mappings.rs`       |            88 |             89 |   98.88% |
| `src/os/linux/seccomp.rs`        |           276 |            279 |   98.92% |
| `src/os/linux/stack.rs`          |           329 |            347 |   94.81% |
| `src/os/typed.rs`                |           167 |            170 |   98.24% |
| `src/os/unix.rs`                 |           413 |            461 |   89.59% |
| `src/os/unix/child.rs`           |           125 |            146 |   85.62% |
| `src/os/unix/forks.rs`           |            23 |             23 |  100.00% |
| `src/os/unix/inherited.rs`       |            97 |            106 |   91.51% |
| `src/os/unix/screen.rs`          |           427 |            470 |   90.85% |
| `src/os/unix/terminal.rs`        |         1,043 |          1,168 |   89.30% |
| `src/os/unix/worker.rs`          |           360 |            418 |   86.12% |
| `src/protect.rs`                 |           585 |            591 |   98.98% |
| `src/protect/closed.rs`          |           155 |            158 |   98.10% |
| `src/protect/folder.rs`          |           136 |            166 |   81.93% |
| `src/protect/options.rs`         |           170 |            170 |  100.00% |
| `src/protect/vec.rs`             |           201 |            230 |   87.39% |
| `src/screen.rs`                  |           407 |            446 |   91.26% |
| `src/stack.rs`                   |           252 |            253 |   99.60% |
| `src/swap.rs`                    |           455 |            481 |   94.59% |
| `src/worker.rs`                  |           341 |            370 |   92.16% |
