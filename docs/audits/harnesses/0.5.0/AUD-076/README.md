# Public input and API checks for AUD-076

These checks use secret-protection-core at `5060160535d50f872787db017924efe31d14b45c` on Linux x86-64.
They use synthetic bytes and ordinary Unicode text. There is no wallet or user input.
The root library is a path dependency with the nfkd feature. The pipe checks use the Unix implementation.

Run from the repository root with the workspace Cargo and Rustup homes, Rust 1.100.1,
Python 3 with Unicode 16.0.0, Git, GNU timeout, and the workspace run-capped helper.
Use a single build job and run the commands one at a time. The recorded machine also
pinned builds to CPUs 12 and 14. Set the CPU list to available processors on another machine.
Only the harness builds use the directory below.

```sh
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
h=docs/audits/harnesses/0.5.0/AUD-076
base=target/aud076-extra
mkdir -p "$base"
run-capped --mem 2900M --time 15m cargo fmt --manifest-path "$h/Cargo.toml" --check
run-capped --mem 2900M --time 15m cargo clippy --locked --manifest-path "$h/Cargo.toml" --target-dir "$base" --all-targets -- -D warnings
run-capped --mem 2900M --time 15m cargo test --locked --manifest-path "$h/Cargo.toml" --target-dir "$base"
run-capped --mem 2900M --time 15m cargo build --locked --manifest-path "$h/Cargo.toml" --target-dir "$base"
run-capped --mem 2900M --time 15m timeout --kill-after=1s 19s python3 -IB "$h/reference.py" "$base/debug/spc-contracts"
run-capped --mem 2900M --time 15m cargo build --locked --manifest-path "$h/Cargo.toml" --target-dir "$base" --release --bin pipe
```

Two tests in `src/main.rs` compare the results from both readers on 10 lengths and five
chunk sizes, then check eight wrong-length results. The Python process computes NFKD
with unicodedata. The Rust program compares both byte length and UTF-8 output. Seed 76
selects from the fixed alphabet in reference.py after three fixed cases. The generator
stops at 250,000 strings or 17 seconds. Exit 0 requires a nonempty completed comparison.
The number of samples can vary with machine speed. This is a valid-input comparison
with a 20-second wall limit including termination, outside the libFuzzer suite.

## Ordering of cancellation and input

Run each of these commands separately. Both return 1 at this snapshot on the test host.
Exit 0 is the required result after correcting AUD-076-API001. A timeout or an error
before the final count is inconclusive.

```sh
run-capped --mem 2900M --time 15m timeout 15s target/aud076-extra/debug/pipe
run-capped --mem 2900M --time 15m timeout 15s target/aud076-extra/release/pipe
```

Each program checks ten independent child readers. A thread records cancellation
and only then notifies the parent via a separate output pipe. The parent either sends
one byte and closes the stream or closes it immediately. The initial read must return
Other. After forget_cancel the next read must return the original byte or EOF.
The handshake fixes the order of cancellation and readiness. Thread scheduling still
determines whether the first read is inside its wait. Review each logged result and
the mismatch count. On the candidate each profile reported 10 mismatches in 10 reads.

## Version comparison

Use a fresh output directory under the build folder. The scanner creates new files
without replacing existing listings. The signed release tag must resolve to
`af9e0ff975ef77ed27289a7ed5a8be26241ce498`.

```sh
cat tests/api_description.rs "$h/items.rs" | CARGO_MANIFEST_DIR="$PWD" rustc --test - --edition 2024 --crate-name list_spc_api -o "$base/list-api"
out=$(mktemp -d "$base/items.XXXXXXXX")
for r in 5060160 v0.5.0
do
    REVISION="$r" INVENTORY="$out/$r.tsv" "$base/list-api" --exact list_public_declarations --nocapture
done
```

Exit 0 with 525 and 426 rows respectively was observed. A row records kind, owner,
name and source path. Count distinct names by the first three columns. Read the
root exports in src/lib.rs separately. The scanner reads Git objects and uses
the repository parser, including its test-module limitation in AUD-076-ARC001.
A matching name alone does not verify its signature or runtime behavior.
