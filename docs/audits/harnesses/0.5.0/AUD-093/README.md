# Functional checks for AUD-093

The input was the uncommitted tree over `74d9327319eb5dc17f7c95bc805ccb4308adf0dc`. The [round](../../../0.5.0.md#aud-093) and its [JSON record](../../../json/0.5.0.json) identify the manifest, commands, exit codes and limits. These checks use public data. They do not measure test coverage.

## Run the checks

Run from the repository root. Follow the workspace toolchain and temperature limits, with one heavy job at a time. Supply an absolute `CARGO_TARGET_DIR` dedicated to this run and a new directory in `E` for evidence. Keep Python assertions enabled. The working tree checks and Linux callers use Python 3, Rust 1.100.1 and the locked dependencies. The reference table expects Python Unicode 16.0 and the Unicode 16 files in `/usr/share/unicode`. The Rust excerpt files are inputs to the Python drivers.

```sh
D=docs/audits/harnesses/0.5.0/AUD-093
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
run-capped -- cargo build --locked --lib
run-capped -- bash "$D/caller.sh" debug
run-capped -- bash "$D/cases.sh" debug build
run-capped -- cargo build --locked --lib --release
run-capped -- bash "$D/caller.sh" release
run-capped -- bash "$D/cases.sh" release build
```

Use `bash "$D/cases.sh" PROFILE CASE` for each compiled profile. Run each case separately under the launcher. The caller reports a discrepancy with exit 1. Build errors and assertion failures in fixtures are separate outcomes. Each file example uses a temporary directory with its own process mask. The detached example starts a new session.

| Case | Comparison |
| --- | --- |
| `control` | Create a file with the requested 0600 permissions. |
| `detached` | Check session leadership and the outcome of giving up a terminal the process does not have. |
| `mode` | Compare a 0400 readback with the reason given for rejecting it. |
| `beside` | Change the owned directory from 0700 to 0755 and inspect the reason for refusal. |
| `taken` | Compare a collision with reuse of a reservation after moving the completed file. |
| `text` | Compare allowed styling and character set selection across every chunk split. |

The editor and input caller runs four key and hangup pairs with the [existing caller](../AUD-092/end.rs), the Unicode display and keystroke comparison, a grid of five-key sequences, twelve truncations and length and cursor checks. The hangup expectation follows the current guide. A ready stream can return end of input.

## Controls

Run Python drivers with `python3 -IB` through the same launcher. Keep the compiler and any temporary output on the same host as the input tree.

| Driver | What to look for |
| --- | --- |
| `waits.py` | Inserts the current Unix input and Windows cleanup routines into deterministic clock tests. No native Windows wait is performed. |
| `model.py directory` | Keeps the real outer method and varies one directory creation result. The last assertion requires the late error to propagate. |
| `model.py input` | Checks the duration given to the Windows input wait against ten positive remainders. |
| `handoff.py` | Inserts the actual registration routine into a synchronous counting model. Compare the input and request counts. No signal is sent. |
| `fixtures.py` | Exercises the reference membership parser and illustrates the order of handler, registration and replay. |
| `guide.py` | Compares the original test body with a type mismatch, and ordinary fields with omitted fields and renamed bindings. The driver reports the original checks’ decisions. |
| `fields.py` | Shows the missing-field list before the follow-up fixture assertions. Check the actual list, since two failures can share an exit code. |
| `flush.py TRACE` | Reads a descriptor trace of the full-flush unit test alone. Requires its scratch directory names from strace -yy. |
| `roles.py BINARY` | Takes the Linux debug unit test executable from the current Cargo log and invokes the nine child-only tests individually. |

The models preserve the supplied source excerpts and substitute the named surroundings. Their outputs describe decisions in those models. They cannot establish timing or OS error rates on another platform. Temporary bad inputs are compiled from standard input. No application source is edited.

## Records

`operations.py` uses the earlier [signature reader](../AUD-087/calls.py) and the input inventory in `E`. `scope.py` joins those results to the per-file digest and test tables. `history.py` checks the original register and local evidence before the new round is inserted. `ledger.py` lists affected prior rows by their one-based positions. The working input for these tools is the pre-report snapshot. Use the retained file list, command records and evidence digests for that snapshot. Later insertions change the historical input hashes.

The standard test commands, auxiliary callers, platform builds, packaging checks and unavailable runs appear in the version record. Reused harnesses remain in their original folders.
