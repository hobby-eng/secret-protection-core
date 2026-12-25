# Harness of KIMI-AUD-085 (JSON `AUD-085`)

These are the scripts and inputs of audit **`KIMI-AUD-085`** (`auditId` `AUD-085`, finding IDs `AUD-085-*`, verdict **`STOPPED`**).

- **Reviewed commit:** `8ef52aa1d7fef64f19c374b7750620205991fa0c` (tree `255bba729ed6d4648359b57db30e5868cb4904de`).
- **Audit record:** [0.5.0.md](../../../0.5.0.md#aud-085) and [JSON](../../../json/0.5.0.json); target table in [TARGETS.md](../../../TARGETS.md).
- **Status of the audit:** stopped early before its execution stages. Local static gates (formatting, dprint with 0.67.1 and 0.63.0, action pins, third-party notices, Clippy for host default/all features and all 14 target triples, rustdoc for all 14 target triples, MSRV 1.100.0 check and feature-composition checks) completed with exit 0. **Local host/i686/wasm test suites, 15-target fuzzing, Miri, AddressSanitizer and `cargo audit`/`cargo deny`/`cargo package` ran 0 times.** Selected V3 deep checks also ran 0 times. Findings in this audit come from source review (2 medium Windows findings still need native Windows runtime regression verification).

## What each script checks and what it did in this audit

| File | What it checks or does | Ran in KIMI-AUD-085? |
| --- | --- | --- |
| `record.py` | Runs one command (Cargo through `run-capped` with memory ceiling and timeout, thermal pauses disabled by `--no-guard`; `--no-run-capped` for direct binary runs in own process group without outer cgroup `memory.max`), writes `<name>.log` and `<name>.command.json` with exact command, env overrides, UTC start/end, exit code and log SHA-256. Retries exit 137 only when `run-capped` reports its cgroup `MEMORY LIMIT reached`, keeping earlier attempt logs. Refuses to overwrite an existing receipt without `--overwrite`. | Yes (61 receipts: 60 exit 0, 1 harness quoting error `notices` exit 1 superseded by `notices-verify` exit 0) |
| `common.sh` | Sourced environment: workspace Cargo/Rustup homes, dprint cache, Valgrind library/binary, dprint 0.67.1, zig 0.17.1, `deep-checks` path, `rec` and `rec_direct` helpers. | Sourced by stage scripts that ran |
| `prepare_inputs.py` | Standard-library preparation of `source-sha256.json`, `plan.json` (40 `CHECK-*` IDs from V2 guide), `targets.json` (14 triples from `TARGETS.md`), `procedure-hashes.json` and `snapshot.json` in a fresh `EVIDENCE` folder. | Equivalent manifests were created for this run; use this script for reruns |
| `integrity.py` | Checks that every tracked file of `SNAPSHOT` still matches `source-sha256.json` and no extra files exist. | Yes, all integrity checks returned `ok: true` (including `integrity-final.json`) |
| `static.sh` | Formatting (root, fuzz, wasm), dprint 0.67.1 and 0.63.0, `notices_check.py`, `action-pins`, 27 Clippy commands, 14 rustdoc `-D warnings` builds, MSRV `1.100.0` check, 9 feature-composition checks and non-enforced `lints-beyond-*` runs. Exits non-zero if any gate command fails (non-enforced lints are counted, not enforced). | Gate commands all completed exit 0; script was stopped inside the non-enforced `lints-beyond` loop (`lints-beyond-x86_64-unknown-linux-gnu` has a `.log` with no exit code and is not credited) |
| `targets.sh` | Prints the 14 target triples parsed from `docs/audits/TARGETS.md` (asserts count 14). | Yes (used by `static.sh`) |
| `notices_check.py` | Python stdlib equivalent of `ci.yml` third-party notices check: compares `cargo tree` package/version pairs with versions in `THIRD_PARTY_NOTICES.md`. | Yes as `notices-verify` (exit 0); initial inline-shell `notices` failed from a bash quoting mistake (kept visible in evidence and report) |
| `core15.py` | Measures `CORE-15` lines of code per `.rs` file (comments, blanks and `#[cfg(test)]` modules excluded) and flags files over 800 lines without header exception. | Yes as a standalone script (0 files over 800 non-test code lines without exception; not invoked by `static.sh`) |
| `zig-i686-cc.sh` | C linker wrapper (`zig cc -target i686-linux-gnu.2.28`) for native `i686-unknown-linux-gnu` test builds on this host. | No (`tests.sh` never started) |
| `wine-runner.sh`, `hold_secretmem.py` | Headless Wine prefix runner and `memfd_secret` lock-quota holder used by `tests.sh`. | No |
| `tests.sh` | Host debug/release/all-features tests, focused doctests and `nfkd`, KeepAwake/own-folder `--nocapture` checks, release stack/register tests, codegen warning check, strace terminal ioctl check, `abort_on_panic` pty test with exact `ok` line check, root/userns/memlock `named-*` checks, `kept` limit matrix and shared-secret-holder roles, non-UTF-8 hard-link path runs, i686 tests via zig, wasm build and Node run, and Wine Windows GNU unit subset with expected Wine-only failures. Exits non-zero on any gate failure. | No — 0 executions |
| `fuzz-campaign.sh` | Fetches with `--locked`, builds all 15 fuzz targets with pinned `nightly-2026-12-19`, then runs each sequentially alone with `-max_total_time=27` inside `timeout -k 1 -s INT 29` (SIGINT at 29 s, SIGKILL at 30 s) on a corpus copy and `-artifact_prefix` into evidence, records runs/wall/cov/ft/SHA-256 in `fuzz-summary.tsv`, runs `cmin` on fresh corpus copies under the same 30 s outer guard, checks lockfile hashes and snapshot integrity. Exits non-zero if any target exits non-zero, runs 0 units, takes more than 30.5 s receipt wall time or changes lockfiles/snapshot. | No — **0 fuzz targets executed** |
| `supply.sh` | `cargo deny` (advisories, bans, sources) and `cargo audit` on all 3 lockfiles, `deep-checks lockfiles`, `cargo semver-checks` against 0.4.1 (`minor` gate + default recorded) and two `cargo package` runs with reproducibility and hygiene checks. Exits non-zero on gate failures. | No — 0 executions |
| `miri.sh` | Miri with `-Zmiri-strict-provenance` on host, i686 and s390x, strict + tree borrows on host, plus a host batch of `compare::tests` and `display::tests` — curated unit-test filters avoiding `Secret`/`SecretVec` guard-page buffers and unmodeled syscalls. Asserts exit 0, no `Undefined Behavior` and a non-zero passed count per run. | No — 0 runs |
| `asan.sh` | Exact AddressSanitizer command and 17 named `--skip` exclusions of `docs/audits/TARGETS.md` with pinned `nightly-2026-12-19` and `-Zbuild-std`, then verifies test result blocks, zero failed/FAILED tests and zero sanitizer error lines. | No — 0 runs |
| `run-v2.sh` | Runs `static`, `fuzz-campaign`, `tests`, `supply`, `miri`, `asan` sequentially (so heavy stages do not compete for RAM/CPU), records per-stage exit codes and UTC times in `v2-stage-status.tsv` and snapshot integrity after each stage. Exits non-zero if any stage fails or snapshot changes. | Started once (`static` ran); whole pipeline stopped by audit halt during `static` |
| `build_report.py` | Deterministically regenerates the two original report files of this stopped audit (`docs/audits/KIMI-0.5.0-aud085.md` and `docs/audits/json/KIMI-0.5.0-aud085.json`) from the original local evidence folder (`docs/audits/KIMI-AUD-085-evidence` relative to the checkout); re-running twice yields byte-identical files. It is a record of this stopped audit, not a generic summarizer of a new rerun folder. | Yes |

## Inputs needed to rerun

1. A clean tree of reviewed commit `8ef52aa1d7fef64f19c374b7750620205991fa0c` (either a clean checkout with no local edits or an extraction made with `git archive 8ef52aa1d7fef64f19c374b7750620205991fa0c | tar -x -C <dir>`). Never run these scripts against a dirty working tree while trying to reproduce the baseline.
2. The `bip_tools` workspace root layout (or equivalent paths passed via environment): `workingspace/cargo` (`CARGO_HOME`), `workingspace/rustup` (`RUSTUP_HOME`), `workingspace/dprint/0.67.1/dprint`, `workingspace/dprint/0.63.0/dprint`, `workingspace/dprint/cache` (`DPRINT_CACHE_DIR`), `workingspace/zig/0.17.1` (`ZIG_DIR`), `workingspace/valgrind/3.26.0` (`VALGRIND_BIN`, `VALGRIND_LIB`), `.github/scripts/verify-action-pins.mjs`, `.github/audits/` (V2 guide and schemas, and `tools/deep-checks/target/release/deep-checks` as `DEEP_CHECKS`).
3. Rust toolchains: `1.100.1` (from `rust-toolchain.toml`) with rustfmt/clippy and all 14 target std libraries (including `aarch64-unknown-linux-gnu` and `aarch64-pc-windows-msvc`), `1.100.0` for the MSRV check, and `nightly-2026-12-19` with `rust-src` and `miri` for fuzz and Miri scripts; `cargo-fuzz` 0.13.2 (`cargo +nightly-2026-12-19 fuzz --version`).
4. For `tests.sh` and `supply.sh`: `cargo-zigbuild` and `zig` (i686 and Windows GNU links), `wine` (optional supplementary Windows GNU subset), `strace` and `prlimit` and `unshare` (Linux named/limit tests), `cargo-deny`, `cargo-audit`, `cargo-semver-checks`, Node for `wasm/run.mjs` (`TARGETS.md`/`ci.yml` pin Node 26.15.1 in CI; this audit did not run local Node).
5. Public test inputs only (synthetic strings/bytes in scripts and unit tests). `tests.sh` does not mount FAT32/NTFS/exFAT images and does not use `sudo`; to run the real-volume ignored tests and `drive_taken_out` reproduction follow `docs/audits/TARGETS.md` and `ci.yml` (or compare exact-commit CI run `51842304652` which already executed them on this commit).

## Exact commands to run from a directory

Run from any directory after setting these environment variables (all scripts derive paths from `SNAPSHOT`, `EVIDENCE`, `WS_HOME` and their own location):

```sh
export WS_HOME=/path/to/bip_tools
export SNAPSHOT=/path/to/clean-tree-of-8ef52aa
export EVIDENCE="$WS_HOME/tmp/kimi-aud085-rerun-evidence"
export CARGO_HOME="$WS_HOME/workingspace/cargo"
export RUSTUP_HOME="$WS_HOME/workingspace/rustup"
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$WS_HOME/workingspace/zig/0.17.1:$PATH"
export VALGRIND_LIB="$WS_HOME/workingspace/valgrind/3.26.0/usr/libexec/valgrind"
export DPRINT_CACHE_DIR="$WS_HOME/workingspace/dprint/cache"
export REVIEWED_COMMIT=8ef52aa1d7fef64f19c374b7750620205991fa0c

HARNESS="$WS_HOME/secret-protection-core/docs/audits/harnesses/0.5.0/KIMI-AUD-085"
# Or, inside a checkout of this repository containing the committed harness folder:
# HARNESS="$SNAPSHOT/docs/audits/harnesses/0.5.0/KIMI-AUD-085"

python3 "$HARNESS/prepare_inputs.py"
bash "$HARNESS/run-v2.sh"
```

`run-v2.sh` runs all six V2 stage scripts in order and finishes all stages even when an earlier stage failed, then exits non-zero if any stage exited non-zero or snapshot integrity failed. To run one stage only, call `bash "$HARNESS/<stage>.sh"` after `prepare_inputs.py` (`static`, `fuzz-campaign`, `tests`, `supply`, `miri`, `asan`). Every script exits non-zero on a failed gate check (`cmin` runs inside `fuzz-campaign.sh` are best-effort corpus minimization bounded by the same 30 s timeout; lockfiles and integrity are still gated by `fuzz-campaign.sh`).

For a standalone check of `CORE-15` file lengths without running stages:

```sh
python3 "$HARNESS/core15.py" "$SNAPSHOT" "$EVIDENCE/core15-lines.json"
```

Expected result on this snapshot: it prints two empty header lists (`src files over 800 non-test code lines without header exception:` followed by `test/other files over 800 total code lines without header exception:`) and exits 0 (exits 1 if any file over the limit is listed).

## Expected outputs

- `prepare_inputs.py` prints `prepared 449 file hashes, 40 checks and 14 targets in <EVIDENCE>` on a clean `git archive` extraction of `8ef52aa` (`.git`, `target` and `EVIDENCE` directories are excluded by both `prepare_inputs.py` and `integrity.py`, so `EVIDENCE` may sit outside or inside `SNAPSHOT`; keeping it outside `SNAPSHOT` in `$WS_HOME/tmp/` as above is simplest).
- In this original stopped audit, expected results were: `static.sh` gate commands all exit 0 (`fmt` ×3, `dprint` ×2, `notices` via `notices_check.py`, `action-pins`, 27 `clippy-*`, 14 `rustdoc-*`, `msrv-1.100.0`, 9 `features-*`); `fuzz-campaign.sh`, `tests.sh`, `supply.sh`, `miri.sh` and `asan.sh` produced **no receipts** (never ran), and no fuzz/Miri/ASan pass is claimed.
- On a full rerun that finishes: each stage script writes `<stage>-summary.txt` (or `v2-stage-status.tsv` for `run-v2.sh`) into `EVIDENCE` and exits 0 only when its own gate checks pass. `fuzz-campaign.sh` writes `fuzz-summary.tsv` with 15 data rows (one per target in `fuzz/Cargo.toml` order) and `fuzz-failed.txt` empty; each `fuzz-<target>.command.json` has `exitCode` 0 and `durationSeconds` at most 30.5 (inner `timeout -k 1 -s INT 29` guarantees cutoff at 30 s of command run time after `timeout` starts), and `lock-hashes-before-fuzz.txt` still verifies. `miri.sh` writes `miri-summary.txt` reading `miri failures: 0` and `asan.sh` writes `asan-summary.txt` with `asan cargo exit: 0; verify failure: 0`.
- Local evidence (`docs/audits/*-evidence/`) is git-ignored and is never committed. Findings' runtime verification (native Windows tests for `AUD-085-API001` and `AUD-085-FUN001`, volume/sshfs tests for prior `fixed` items) still has to be performed on the corresponding fix commits; a green harness run on `8ef52aa` does not verify those open findings away.
