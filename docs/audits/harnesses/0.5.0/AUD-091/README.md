# Repeating the functional checks from AUD-091

The reviewed source is `8aa1c0bfee8de4b1b2e84cb3f464c36140a30dd9`. The [version report](../../../0.5.0.md#aud-091) records a later edit to the audit files only. These callers use synthetic strings, a new pseudoterminal and new empty files. No existing user files or terminal input are needed.

Run from the crate root with the workspace Cargo and Rustup homes, Rust 1.100.1 and its target libraries, Linux x86-64, Python 3 and strace. The scripts take a dedicated Cargo target directory and the standard workspace launcher. Build the ordinary caller before the conditional editor example. The latter enables a separate module in the library. Each comparison exits nonzero on a discrepancy.

```sh
h=docs/audits/harnesses/0.5.0/AUD-091
export CARGO_TARGET_DIR="$PWD/target/aud091"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
export CPU_HOT=90 CPU_COOL=85 ACPI_HOT=90 ACPI_COOL=85
run-capped --time 17m -- cargo build --locked --lib
run-capped --time 17m -- cargo test --locked --test secret_memory --no-run
```

Set `memory_test_executable` to the executable path printed by the last command. For `wait.sh` use the default library built above or the corresponding default debug rlib that Cargo built for the integration tests. Run each command separately so a failed comparison does not hide later results.

```sh
run-capped --time 17m -- python3 -IB "$h/controls.py" "$memory_test_executable"
run-capped --time 17m -- python3 -IB "$h/compare.py"
run-capped --time 17m -- bash "$h/wait.sh" "$CARGO_TARGET_DIR/debug/libsecret_protection_core.rlib"
run-capped --time 17m -- bash "$h/clients.sh"
```

| Check | Expected on the reviewed source |
| --- | --- |
| `controls.py` | Exit 0. Three data-limit measurements, 22 comparisons, a failed child, three cgroup membership strings, a unit conversion, two registry formats and seven thread-field offsets. |
| `compare.py` | Exit 1. Five differences covering the effective hard limit, both process limits under a cgroup and two configured page-file comparisons. |
| `wait.sh` | Exit 1. The first query succeeds normally. When the test delays the return from the first poll, the query misses the letter sent at 250 ms. The next query finds it. A scheduling error outside the permitted write interval is a fixture failure. |
| `clients.sh` | Exit 101. The two empty publications succeed. A fixed pair of legacy coordinates changes the result of DEL while BS still erases the preceding letter. |

The first two scripts compile functions taken directly from this checkout. A change to the function names or layout can require a change to the extraction step. The registry examples compare in-memory representations, separate from the Windows tests that run the system tool.

## Platform documentation

Generate the public pages with all Cargo features. `public_docs.py` compares the presence and absence of 266 named calls against the guide. The 24 calls under the separate conditional reader configuration do not appear in ordinary rustdoc. Exit 0 means the selected platform agreed with all rows.

```sh
export RUSTDOCFLAGS=-Dwarnings
run-capped --time 17m -- cargo doc --locked --no-deps --all-features
python3 -IB "$h/public_docs.py" linux "$CARGO_TARGET_DIR/doc"
for spec in windows:x86_64-pc-windows-gnu mac:aarch64-apple-darwin android:aarch64-linux-android ios:aarch64-apple-ios wasm:wasm32-unknown-unknown
do
    target=${spec#*:}
    run-capped --time 17m -- cargo doc --target "$target" --no-deps --all-features --locked || exit 1
    python3 -IB "$h/public_docs.py" "${spec%:*}" "$CARGO_TARGET_DIR/$target/doc" || exit 1
done
```

## Main suites

The local audit ran the three profiles with `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $h/spacing.sh"`. This waits 25 seconds before launching the worker test executable and then replaces the shell with that executable. It leaves all measured deadlines unchanged.

```sh
run-capped --time 17m -- cargo build --locked --release --example abort_on_panic
install -m 755 "$CARGO_TARGET_DIR/release/examples/abort_on_panic" "$CARGO_TARGET_DIR/spc-abort-091"
export SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$CARGO_TARGET_DIR/spc-abort-091"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $h/spacing.sh"
run-capped --time 17m -- cargo test --locked --no-fail-fast
run-capped --time 17m -- cargo test --locked --release --no-fail-fast
run-capped --time 17m -- cargo test --locked --all-features --no-fail-fast
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER
```

Each suite should exit 0. Inspect messages about omitted cases separately. The [AUD-076 readers](../AUD-076/), [AUD-087 guide checks](../AUD-087/), [AUD-089 callers](../AUD-089/) and [AUD-090 examples, save and error checks](../AUD-090/) remain in their original directories. The AUD-090 memory driver targeted the previous three-field format. Use the four-field checks here for this revision.

## Source identity

Run `python3 -IB docs/audits/harnesses/0.5.0/AUD-091/identity.py` with both commits available locally. It reads each of the 552 original Git blobs without changing the checkout. Exit 0 confirms the original tree, ordered SHA-256 manifest and the exact set of three files changed by the follow-up record.
