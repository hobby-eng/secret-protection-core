# Functional checks for AUD-090

Run these commands at the root of secret-protection-core on Linux x86-64. The [report](../../../0.5.0.md#aud-090) identifies the source revision and gives the results. Use Rust 1.100.1, the workspace Cargo and Rustup homes and a dedicated target directory. All fixtures use public bytes. The scripts need no removable or network drive.

```sh
export CARGO_TARGET_DIR="$PWD/target/aud090"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=1
export CPU_HOT=90 CPU_COOL=85 ACPI_HOT=90 ACPI_COOL=85
h=docs/audits/harnesses/0.5.0/AUD-090
run-capped --time 17m -- bash "$h/saves.sh"
run-capped --time 17m -- python3 -IB "$h/examples.py"
run-capped --time 17m -- cargo test --locked --test secret_memory --no-run
```

Use the path Cargo prints for the last executable as the argument to `controls.py`. Run the following two checks separately. Each returns a failure on the reviewed commit.

```sh
run-capped --time 17m -- python3 -IB "$h/controls.py" "$memory_test_executable"
run-capped --time 17m -- bash "$h/messages.sh"
```

- `saves.rs` changes the file handle in a writer and checks which file was published, which file was emptied, and what remains after retry. It covers all four combinations of staging and reservation in a fresh directory. Only the unwind build exercises a panicking writer.
- `examples.py` type-checks each Rust block from the README and API guide as its own crate. It selects default, fault injection or the conditional reader interface and emits metadata. It does not run the examples.
- `controls.py` compiles the predicates extracted from the reviewed source with `controls.rs`. It runs the real data-limit role twice under different executable names, then checks synthetic memory figures, registry display strings and seven positions of the thread count. A machine with no measurable room may miss the executable-name difference. The Windows string test runs on Linux and does not query the registry.
- `messages.rs` formats a public stop error on its own and inside a cleanup error. It checks the resulting text without inducing a disk failure.

The earlier [reader checks](../AUD-076/), [API checks](../AUD-087/) and [regression checks](../AUD-089/) remain in their original directories. Use the terminal observations from `pty.sh` with the current contract. The historical comparison expected a terminal timeout to end the read.
