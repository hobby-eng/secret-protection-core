# Functional checks for AUD-094

The [review](../../../0.5.0.md#aud-094) covers commit `7b3dcdbd59c9779f798dbd2efb13e0c18238139c`. The [machine-readable record](../../../json/0.5.0.json) identifies the source, commands, runners, checksums, omissions and results. Commit `2f48c6c` changed three audit files while the checks ran. The crate built after that update has its own revision and checksum.

## Linux callers

Use the repository root, the workspace toolchain, one job and the thermal guard. Set `CARGO_TARGET_DIR` to a separate absolute build directory. Python uses assertions and the Rust excerpts use the 2024 edition. Inputs are synthetic.

```sh
set -euo pipefail
D=docs/audits/harnesses/0.5.0/AUD-094
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
run-capped -- cargo build --locked --lib
run-capped -- python3 -IB "$D/callers.py" debug
run-capped -- cargo build --release --locked --lib
run-capped -- python3 -IB "$D/callers.py" release
run-capped -- python3 -IB "$D/directory.py"
run-capped -- python3 -IB "$D/fields.py"
```

- `ordinary.rs` checks nested strict work, a child thread, directory results and the bytes returned by interleaved terminal writes at every pair of cut positions in four inputs.
- `observations.rs` prints the results of removing an empty reservation with two names, counting callbacks and retrying after an incomplete discard. The driver writes two public fragments through a nonblocking pipe. It releases the second fragment only after seeing the first result.
- `directory.py` inserts the exact current `make_folders` loop into `directory.rs` in memory. Its lookup substitutes a retained probe and concurrent creation independently. This tests the branch decision. It does not reproduce a hardware failure.
- `fields.py` compiles the guide checker's own fixture with a range of field patterns in memory. Compare the missing-field lists, including those for two byte literals.

For observation scripts, exit zero means the observation completed. Compare the printed results with the contract before judging the check.

`directory.py` and `fields.py` take parts of the sources by their text and fit the commit reviewed alone. On a later state both end with 1 from the compiler, which says nothing about their findings: the tests that the register names check those.

`controls.py` adapts only the three cgroup fixture calls in [the earlier driver](../AUD-091/controls.py) to byte slices and `Path` values. Supply the current debug `secret_memory` test executable as the first argument. The results are compared using the original limit, registry and thread-count controls. The earlier `taken` example requires an older diagnostic. In this version use the crate test `files::reserved::tests::a_reserved_file_is_filled_once` to check the full qualified message.

## Evidence readers

Set `E` to the local evidence folder. `hosted.py` consumes the CI run and job metadata from `hosted-input.json` and the decoded job logs named `ci-<job>.log`. It checks the revision and retains partial observations and ignored test names. Repeated jobs and reruns can repeat test names. A row count cannot be used as a distinct-test total.

`reconcile.py` takes the original and subsequent commit IDs from `H` and `AFTER`. It checks `files.sha256` and `after.sha256` against the two commits, verifies the three-file boundary and reconciles prior statuses and harness digests. Existing [AUD-093 callers](../AUD-093/README.md) provide the selector, file, Unicode and wait controls. No fuzz target is run by these scripts.
