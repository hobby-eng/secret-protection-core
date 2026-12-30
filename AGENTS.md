# secret-protection-core

Read the workspace `AGENTS.md` and the coding guides it names before changing this library. The checkout uses Rust 1.100.1 with the targets in `rust-toolchain.toml`. On the workspace laptop, use the workspace Cargo and Rustup homes and prefix Cargo commands with `run-capped --`.

## Where to work

The public buffer and isolation APIs live in `src/protect.rs` and its submodules. The worker protocol is in `src/worker.rs`. The page abstraction lives in `src/os.rs`, and the platform calls are in the modules under `src/os/`. Keep unsafe production code in the OS modules, in `src/protect/folder.rs` for its directory calls, in `src/channels.rs` for the `unsafe fn close_inherited`, in `src/window.rs` for the `unsafe fn exclude_from_capture`, in `src/stack.rs` for the work and the result that `with_cleared_stack_steps` hands over by address and in `src/protect/text.rs` for the text that `SecretText` reads without a second check, with a `SAFETY` comment for each unsafe block. Keep a word of a thread in the crate's `thread_word!`, not in `thread_local!`, outside tests and code for Linux alone: on Android, Apple's systems and Windows with the GNU toolchain a thread's first use of one allocates, and a full heap ends the process.

Secret owners use fixed-capacity storage, wipe it on normal destruction in its owning process, and keep the contents out of debug output. Best-effort APIs report the protections the OS granted. Strict calls return errors when required properties are missing. Check the [platform contracts](docs/TECHNICAL.md) when changing an allocation, worker or isolation guarantee. Update the [API description](docs/API.md) when a change affects callers. Name every public item in inline code. Write a member as `Owner::name` or name it in the same section as its owner. For an enum field, put the field inside its variant's braces in the same inline code span and name the enum in that section. See `tests/api_description.rs`. Update the [security policy](SECURITY.md) if it changes what an application can protect.

An audit, a review of findings or a remediation follow-up of this library follows the workspace's audit rules, `../.github/instructions/audits.instructions.md`, and the procedure files they name in `../.github/audits/`: `FULL_AUDIT_GUIDE_V2.md` (section 17 for Rust crates and every target they are built for), `FULL_AUDIT_GUIDE_V3.md` before a major release, `AUDIT_STANDARD.md`, `AUDIT_TEMPLATE.md`, and the schemas `audit-version.schema.json` and `audit-report-rust.schema.json`, with this repository's [targets and audit notes](https://github.com/hobby-eng/secret-protection-core/blob/main/docs/audits/TARGETS.md). Each version has one record, `docs/audits/<version>.md` and `docs/audits/json/<version>.json`, its harnesses in `docs/audits/harnesses/<version>/`.

## Checks

The main crate uses these fast gates (CORE-43).

- `cargo fmt --check`
- `cargo clippy --locked --all-targets -- -D warnings` for the host, and again with `--all-features`. Add `--target <triple>` before `--` for each target in `rust-toolchain.toml`.
- `cargo test --locked` and `cargo test --locked --all-features`, which alone runs the tests behind a feature and, on Linux, builds the examples of `docs/API.md`, but for that of the fuzz builds: `RUSTFLAGS="--cfg fuzzing" RUSTDOCFLAGS="--cfg fuzzing" cargo test --locked --doc --all-features -- --ignored`. The integration binaries `isolation`, `secret_memory` and `worker` each use a custom main and run parts of the suite in child processes.
- On Linux, `cargo test --locked --lib limits_come_only_from_the_process_own_folder`: where a thread cannot have a descriptor table of its own, as a sandbox may refuse, it still passes, with exit status 0, and says `not checked here:` and what it left out on standard error. A run that counts as evidence shows no such line there; where `CI` is set the test fails instead.
- On Linux, a build that aborts on a panic under a terminal: `cargo build --locked --release --example abort_on_panic`, then `cargo test --locked --test isolation` with `SECRET_PROTECTION_CORE_ABORT_EXAMPLE` set to `target/release/examples/abort_on_panic`; without the variable the check reports itself ignored.
- After a change of saves or folders, on a FAT32 or exFAT volume mounted for the user, on Linux with `uid=` and `umask=0022` or `umask=0077`, or on an NTFS image that ntfs-3g mounts there without root rights, whose folder the variable names: `SECRET_PROTECTION_CORE_OPEN_VOLUME=<folder> cargo test --locked --test open_volume -- --ignored --nocapture`. Its tests, nine on Unix and six on Windows, are ignored otherwise. CI mounts FAT32 and, with ntfs-3g, NTFS on Linux, and FAT32 and exFAT on macOS and Windows. `--test drive_taken_out`, one test, also needs `SECRET_PROTECTION_CORE_DRIVE_GOES` and `SECRET_PROTECTION_CORE_DRIVE_RETURNS`, programs that take that volume away and bring it back to the same path, as CI's do.
- After the same change, on a network folder that gives each name of a file a number of its own, as sshfs does, or, on macOS, on an SMB share whose server offers no full flush, as Samba by default: `SECRET_PROTECTION_CORE_NETWORK_FOLDER=<folder> cargo test --locked --test network_folder -- --ignored --nocapture --test-threads=1`. Its four tests are ignored otherwise. CI mounts a folder with sshfs on Linux x86-64 and two shares of a Samba server on macOS on Apple silicon.
- `dprint check` for the Markdown, JSON, TOML and YAML, with the plugins `dprint.json` pins.

The CI workflow runs these checks on Linux x86-64, the stack-clearing tests in the release profile too, and runs the tests on Linux ARM64, macOS on Apple silicon and Intel, Windows on x86-64 with MSVC, linked with `/CETCOMPAT`, and GNU and on ARM64, and 32-bit x86 Linux, with Clippy on the Linux ARM64 and the two Windows MSVC runners too, as those targets are not in `rust-toolchain.toml`, whose list the x86-64 job lints (a cross lint of them passes there once their standard library is installed; linking and running them is separate evidence), the WebAssembly checks of `wasm/` in Node, the tests in an iOS simulator, and the tests of x86-64 Android, a target kept for tests, in an emulator with the runner's KVM. The RustSec workflow checks the root, fuzz and `wasm/` lockfiles. The separate fuzz workspace has its own manifest and lockfile. To check it locally, use `cargo fmt --manifest-path fuzz/Cargo.toml --check`, `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins -- -D warnings`, and `cargo audit -f fuzz/Cargo.lock`.

Before a release or after changing data exchanged between processes, read from a terminal, from a script's standard input, from the cgroup files or `uid_map`, `maps`, `smaps`, `status`, `meminfo` or `fdinfo` of /proc or from the registry's list of page files, or how text from outside is shown, run the sanitizer-backed fuzz targets that `fuzz/Cargo.toml` names, every one of them, as the loop below reads them from it: `setting`, `report`, `keystrokes`, `frames`, `roster`, `editor`, `lines`, `cgroup`, `display`, `reader`, `nfkd`, `terminal_filter`, `uid_map`, `mappings`, `proc_numbers` and `page_files`. Build them first, so that the 30 seconds of wall time each gets are its run's own, then run them in turn. libFuzzer's own timer ends a run after 27 seconds; `timeout` sends SIGINT at 29 seconds and kills what is left at 30. Only exit 0 is a clean run: 124 or 137 means the guard cut the target off, and any other exit is a crash or an error, each to be read. The hosted runs in `fuzz.yml` and `release.yml` keep their own budgets.

```sh
(
  set -e
  fuzz="--fuzz-dir fuzz --target x86_64-unknown-linux-gnu"
  cargo +nightly fuzz build $fuzz
  targets=$(sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml)
  for target in $targets; do
    timeout -k 1 -s INT 29 cargo +nightly fuzz run $fuzz "$target" -- -max_total_time=27
  done
)
```

Every target but keystrokes, reader and nfkd uses `--cfg fuzzing` to reach its reader through `src/fuzzing.rs`; those three call the public API. Follow [the coverage procedure](docs/COVERAGE.md) to include the worker and isolated subprocesses in a Linux line-coverage measurement.
