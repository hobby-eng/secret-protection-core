# Reproducing AUD-089

These checks use the source at `923feabeae0c4419226a607c0f451b68f80313fe`. The checkout used for the tests was `b674fa09cb3a3c2c4a25f1953911b00e45a6348f`. Only two audit records changed between those revisions. The [report](../../../0.5.0.md#aud-089) gives the scope and limits of each result.

Run from the repository root on Linux with the pinned Rust toolchain and cached dependencies. Use a separate Cargo target and run one job at a time. The examples use the workspace resource limiter. The PTY cases need Python 3 and a working pseudoterminal. The file check needs strace.

```sh
audit=docs/audits/harnesses/0.5.0/AUD-089
export CARGO_TARGET_DIR="$PWD/target/aud089"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=1
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
export CPU_HOT=90 CPU_COOL=85 ACPI_HOT=90 ACPI_COOL=85
python3 -IB "$audit/snapshot.py"
python3 -IB docs/audits/harnesses/0.5.0/AUD-087/calls.py
run-capped --time 17m -- bash "$audit/consumer.sh"
```

The snapshot check reads historical report bytes from Git and current implementation bytes from disk. The signature comparison checks owners and signatures. The caller runs 16 rounds per build with nested calls, a sibling thread and an unwind check in the debug build.

## Allocation results

Build `cargo test --locked --test secret_memory --no-run` under the limiter. Pass the executable path Cargo reports as the sole argument to `roles.sh`. Repeat with `--release` and with `--all-features`. Do not run the three at once. They share the user's memory-lock allowance.

```sh
run-capped --time 17m -- bash "$audit/roles.sh" "$memory_binary"
```

The script uses the test crate's own roles. Each count is the number of allocation positions reached in that mode. Exit 42 ends the count. The last two lines report the type of the second buffer after a refused or successful first allocation. A pair of zeros confirms secret memory in both children. A pair of 43s confirms only that both used ordinary memory. The driver checks equality and prints both codes so the two cases can be distinguished.

## Two comparisons that fail at this revision

Run the following commands separately. The comparisons return a nonzero status on a mismatch.

```sh
run-capped --time 17m -- bash "$audit/compare.sh"
```

The fixture compares three direct reads with the public reader on the same noncanonical terminal. It supplies a public byte after 600 ms if the read still waits. A second fixture compares both public queries on the controller and slave. The observer `pty.sh` prints the results. The wrapper `compare.sh` checks both comparisons.

Build `cargo test --locked --lib --no-run` under the limiter. Set `library_binary` to the executable Cargo reports.

```sh
run-capped --time 17m -- bash "$audit/flush.sh" "$library_binary"
```

The existing test passes because it checks immediate content. The wrapper looks for a successful sync in the test folder other than the one for the replacement handle. The trace in this round showed just one sync, for `other`. A passing wrapper alone would not prove the identity of the synced file or ordering relative to publication. Confirm both separately when evaluating a fix.

The JSON companion records the remaining Cargo commands, failed harness attempts, standard test runs, runner IDs and log hashes. The raw logs and the wall-clock samples are local evidence.
