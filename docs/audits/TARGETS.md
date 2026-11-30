# Targets and audit notes

What an audit of `secret-protection-core` needs beyond the workspace's audit guide, version 2, whose section 17, "Rust crates and native targets", applies here. The audit reconciles this file with `rust-toolchain.toml`, the workflows [ci.yml](../../.github/workflows/ci.yml), [release.yml](../../.github/workflows/release.yml), [fuzz.yml](../../.github/workflows/fuzz.yml) and [audit.yml](../../.github/workflows/audit.yml), the [README](../../README.md), the [API guide](../API.md) and the [platform guide](../TECHNICAL.md), and reports a mismatch. A report records the SHA-256 of this file.

## Target matrix

Three things stay apart here: whether the project supports a target (its documents claim it), whether a release audit must run it, and what CI does now. A result belongs to the report, never to this file. A supported target whose required run has no runner yet leaves a release audit INCOMPLETE, until a runner exists or the documents narrow the claim.

| Target | Support | Release audit runs it | CI now | Runner and minimum cases |
| --- | --- | --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Supported | Required | Clippy; tests; stack tests in release; terminal tests under strace | Native Linux. Memory locks and dump policy, `fork`, seccomp and Landlock outcomes and their reach, user, network and IPC namespaces, folder grants, worker admission and shutdown, the worker's socket channel, pseudo-terminals. Record kernel features and partial skips. |
| `aarch64-unknown-linux-gnu` | Supported | Required | Clippy and tests on its own runner; stack tests in release | ARM64 Linux. The filter's AArch64 table, the page size it runs with, speculation outcomes. A kernel with the advertised protection where the runner's lacks it. |
| `i686-unknown-linux-gnu` | Test only: the 32-bit sizes, not a supported platform | Optional; an ordinary audit runs it | Clippy; tests; stack tests in release | x86-64 host with the 32-bit C library. Sizes near `isize::MAX` and casts, which the 32-bit WebAssembly and ARM targets share, and the native stack tests, which WebAssembly does not run: its stack code is another. No seccomp filter on this target. |
| `armv5te-unknown-linux-gnueabi` | Test only: Linux without the seccomp filter, not a supported platform | Optional | Clippy only | Clippy, which compiles the Linux code paths without the filter. QEMU user mode with the ARM sysroot and `binfmt_misc` only for a closer look. |
| `aarch64-apple-darwin` | Supported | Required | Clippy; tests; stack tests in release; isolation and worker tests under the hardened runtime | ARM64 macOS. Mach region census, sandbox and folder scope, terminal isolation, child collection, 16 KiB pages. |
| `x86_64-apple-darwin` | Supported | Required | Clippy; tests; stack tests in release; isolation and worker tests under the hardened runtime | Intel macOS on `macos-15-intel`; [GitHub's list of hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) says which Intel macOS runners it still offers. The cases of the ARM64 macOS row with 4 KiB pages. |
| `x86_64-pc-windows-msvc` | Supported | Required | Clippy and tests on its own runner; stack tests in release | Native Windows. Memory and its lock under `ClosedSecret`, AppContainer worker, process and thread access lists, tokens, the named pipe and its nonce. |
| `x86_64-pc-windows-gnu` | Supported (in `rust-toolchain.toml`) | Required | Clippy; tests; stack tests in release | Link with MinGW and run on Windows: calling conventions and Windows API errors, the cases of the MSVC row. |
| `aarch64-linux-android` | Built and linted; no runner tests it yet, as the README says | Optional until a runner exists | Clippy only | An app process on a device or ARM64 emulator, with the NDK, API level and page size recorded: memory protections, the dedicated native thread's restrictions, refused outcomes, no worker. No runner yet. |
| `aarch64-apple-ios` | Built and linted; no runner tests it yet, as the README says | Optional until a runner exists | Clippy only | A signed test app on a device: native buffers, the core-dump limit, no worker. No runner yet. |
| `aarch64-apple-ios-sim` | Built and linted, for apps tested in the simulator on Apple silicon; no runner tests it yet, as the README says | Optional until a runner exists | Clippy only | The simulator, for the cases of the device row it can show. No runner yet. |
| `wasm32-unknown-unknown` | Supported | Required | Clippy; the checks of `wasm/` in Node | The module `wasm/` builds, in the Node that CI pins: heap buffers, input encoding, a stack clearing that stops above the end of the stack the linker gives, and `Unsupported` from every worker start, timed ones with a zero deadline included, from stacks, from channels, from closing inherited descriptors and from the swap check. |

The README's "Linux" is built and tested with glibc only: musl, big-endian Linux and WASI are neither built nor tested, and stay out of support until the documents say otherwise.

## Fuzzing and analysis budgets

- Ordinary audit: each fuzz target for 30 seconds of wall time on the auditor's machine, built first and cut off by `timeout` at 30 seconds as AGENTS.md shows, only exit 0 counting as clean, and the latest `fuzz.yml` run on GitHub, which anyone can also start by hand for a commit; Miri on the host, and on i686 and s390x for the memory and encoding code.
- Release audit: each fuzz target for 90 seconds, as `release.yml` runs them on the candidate before it packages, and AddressSanitizer on the Linux x86-64 suite. The long campaign, 30 minutes a target, runs after the tag in `fuzz.yml`, which the release does not wait for: the audit records the latest such run, or that a target has had none yet, and a crash it finds is fixed in the next version, with its input as a regression test.

## Platform properties

- The seccomp filter exists only for little-endian x86-64 and AArch64; elsewhere on Linux isolation reports it missing.
- Page sizes: 4 KiB on x86 Linux, Windows and Intel macOS, 16 KiB on Apple silicon, 4, 16 or 64 KiB on ARM64 Linux; record the device's or image's on Android.
- `ClosedSecret` on Windows: `locked` keeps its pages locked and open, `with_capacity` closes them and loses the lock.
- macOS logs through a buffer shared with the log daemon, which isolation brings in; the channel census leaves it out.

## Tests

- `tests/isolation`, `tests/secret_memory` and `tests/worker` have their own `main` and start this executable again in child roles: count from their output that every role ran, and give an emulator `binfmt_misc` so that the roles start.
- A check that a platform cannot make reports `ignored` or `not checked here` with its reason; list each in the evidence.
- The stack tests read the process's own stack through the system (`/proc/self/mem` on Linux, `mach_vm_read_overwrite` on macOS, `ReadProcessMemory` on Windows), search at every byte, and run in the release profile too, on every native job.
- The crate has no `cfg(miri)`: Miri runs the unit tests it can, by filter. Tests that make a `Secret` or a `SecretVec` are out of its reach: their pages have guards Miri does not map.
- Under AddressSanitizer these are skipped, each for a reason of the sanitizer's: the four native lock assertions, whose locking ASan's interceptor changes; the memory-limit role, whose `RLIMIT_DATA` ASan's own mappings outgrow; the four stack tests that search the stack for a work's marks (`a_cleared_stack_holds_none_of_the_work`, `clear_stack_alone_clears_what_the_work_left`, `locals_of_the_closure_itself_are_cleared_too`, `a_panic_unwinding_out_of_the_work_clears_the_stack_too`), as ASan's redzones beside each array are bytes no write of the program reaches; the `deep-clearing` role, whose bound ASan's larger frames miss; and the `stack-marks` role, whose marks ASan's redzones keep.
- The `terminal-leader` role makes a pseudo-terminal its controlling terminal, so that giving it up is checked on a real one; the `deep-clearing` role, isolated on Linux and Android with no descriptor left to open, clears the main thread's stack of 32 MiB, growing it by a page or two at most, with 1 MiB of address space left too, and after work took it near its limit to there, and elsewhere on Unix to that stack's end; the `stack-marks` role, on Linux and Android, that such a clearing leaves none of that work's marks, in the lowest page the stack reached too, in the short form, with a margin of 1 MiB and in steps of 16 KiB, and that shallow work at the deepest point the stack has reached is cleared in steps of 16 and 8 KiB and by the short form right after it; the `fork-guards` role checks that a child of `fork` leaves its parent's private screen and switched terminal alone; the `thread-fork-clearing` role, on Linux, that a child of `fork` made after isolation by a thread of 4 MiB clears most of that thread's stack, which no other end gives.
- On Linux x86-64 two checks count only when they ran: the cgroup test `limits_come_only_from_the_process_own_folder`, run with `--nocapture`, prints `skipped` where a thread can have no descriptor table of its own, and the `screen-tables` role reports itself ignored there; both fail instead where `CI` is set. The panic hook of a build that aborts runs for real only in `examples/abort_on_panic.rs` built in the release profile (`panic = "abort"`): `a build that aborts on a panic puts the terminal back and leaves the screen` runs it on a pseudo-terminal where `SECRET_PROTECTION_CORE_ABORT_EXAMPLE` names it, and is ignored otherwise; the CI job and the local gate require its `ok` line.

## Fuzzing, coverage and release

- Fuzz targets in `fuzz/`, with their own lockfile: `setting` (the worker's setting, Windows channel included), `report` (the startup report with its clean-start flag), `keystrokes` (a window's keys), `frames` (requests and answers), `roster` (the Windows census), `editor` (UTF-8 and UTF-16 input through the line editor), `lines` (a script's standard input, as `read_secret_line` takes it, which a fuzz build lets drop 64 bytes at most of a line too long, so that short inputs reach the bound) and `cgroup` (/proc/self/cgroup and /proc/self/mountinfo, as `swap_forbidden` reads them). `release.yml` and `fuzz.yml` run every target the manifest names, with the pinned nightly and cargo-fuzz, for the budgets above.
- Coverage: [the coverage report](../COVERAGE.md) gives the command and its input manifest; it covers Linux x86-64 only.
- `release.yml`, on a tag, runs `ci.yml`, `audit.yml` and the fuzz targets, then packages the crate, uploads the package as a workflow artifact and attests its build provenance. It does not check the tag's signature: the audit checks the signature, the tag's commit, the package bytes and the attestation.

## Permanent gaps

A real Windows console, macOS access lists and volumes mounted to ignore owners, the macOS file probe with its name taken, a repeated macOS grant's probe, the Android and iOS runs until a runner exists for them, and the Intel macOS run if GitHub stops offering an Intel macOS runner.
