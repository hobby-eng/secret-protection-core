# Consumer and fixture checks for AUD-078

These programs check the public file and input contracts and the portability of existing Linux
test executables. The reviewed revision of secret-protection-core is
`22375f471d51fcc6784c59126030a2bb5bbb6200`. All text and file contents are synthetic.
There is no coverage instrumentation. Additional replays use the earlier
[pipe client](../AUD-076/README.md) and [terminal and reservation clients](../AUD-077/README.md).

Run from the crate root on x86-64 Linux as an ordinary user, with Rust 1.100.1, Python 3,
an ordinary Unix filesystem with a 255-byte name limit and a writable target directory.
Use the workspace's toolchain environment. Keep the local target directory at its default.
Use a new empty directory per case. On another platform these are not portable test results.

```bash
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
h=docs/audits/harnesses/0.5.0/AUD-078
mkdir -p target
receipts=$(mktemp -d "$PWD/target/aud078-records-XXXXXXXX")
for profile in debug release; do
  flag=
  if [ "$profile" = release ]; then flag=--release; fi
  run-capped --mem 2400M --time 15m cargo build --locked --lib $flag --message-format json > "$receipts/$profile.jsonl" || exit 1
  run-capped --mem 2400M --time 15m python3 -IB "$h/compile.py" "$receipts/$profile.jsonl" || exit 1
  run-capped --mem 2400M --time 15m python3 -IB "$h/compile.py" "$receipts/$profile.jsonl" names || exit 1
  run-capped --mem 2400M --time 15m timeout 25s "target/aud078-$profile" streams
  PUBLIC_TRIAL=$(mktemp -d "$PWD/target/aud078-layout-XXXXXXXX") run-capped --mem 2400M --time 15m "target/aud078-$profile" files
  for mode in ending file folder; do
    PUBLIC_TRIAL=$(mktemp -d "$PWD/target/aud078-names-XXXXXXXX") run-capped --mem 2400M --time 15m "target/aud078-names-$profile" "$mode"
    echo "$profile $mode returned $?"
  done
done
```

`compile.py` uses Cargo's JSON filenames to locate the linked library and its dependencies.
The release client selects the library's panic strategy. A compilation failure is an error.
The checks use zero for agreement and nonzero for a discrepancy or setup failure.
A timeout is inconclusive. Examine the printed control results before interpreting a failure.

- `streams` requires 13 pipe streams with 221 line results, 13 end-of-input checks and
  320 bounded or exact reads, including interrupted short reads.
- `files` expects eight save configurations to complete. It checks failed writes, retries,
  occupied names, non-ASCII paths and the public cleanup result.
- `file` and `folder` use the default private staging layout. A 255-byte control must succeed.
  A 256-byte component must be refused without running the writer. The client expects no
  lingering empty container or cleanup record after the refusal.
- `ending` compares the reported outcome for an existing regular file with three spellings
  in a non-writable directory. It checks that the original bytes and entry count stay unchanged.
  A nonzero result indicates a difference in error classification.

## Existing test executables

Use a fresh test log from this checkout. The helper starts only the named tests or roles
and reads the executable paths from the log. The signal mask is changed for child startup
and restored in the caller. The unit case has a three-second deadline and each role has twelve
seconds. Do not run this helper with logs from an untrusted source.

```bash
run-capped --mem 2400M --time 15m cargo build --locked --release --example abort_on_panic || exit 1
export SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$PWD/target/release/examples/abort_on_panic"
run-capped --mem 2400M --time 15m cargo test --locked --no-fail-fast > "$receipts/tests.log" 2>&1 || exit 1
binary=$(sed -n 's|.*Running unittests src/lib.rs (\(target/[^)]*\)).*|\1|p' "$receipts/tests.log")
for mask in 0022 0077; do
  TMPDIR=$(mktemp -d "$PWD/target/aud078-mask-XXXXXXXX") run-capped --mem 2400M --time 15m bash -ec 'umask "$1"; exec "$2" --exact files::options::tests::an_open_volume_is_saved_on_only_where_allowed --nocapture' spc-test "$mask" "$binary"
  echo "mask $mask returned $?"
done
for mode in clear blocked; do
  run-capped --mem 2400M --time 15m python3 -IB "$h/inherited.py" "$mode" "$receipts/tests.log"
  echo "$mode returned $?"
done
```

The expected outcome is one passing volume fixture under each process mask and three
successful subprocesses under each signal mask. The inherited-mask check returns 1 on
failure or deadline. The volume checks use the test executable's own exit status. These
are fixture checks on an ordinary filesystem, separate from CI's actual FAT32 mounts.

## Recorded outcome on the reviewed revision

Both profiles passed the stream and normal file checks. The three name checks returned 1
in each profile. Each 256-byte case left one empty directory through two cleanup calls.
The ending comparison reported six differences. The 0022 control passed and the 0077
case failed at the simulated volume assertion. All three clear signal controls passed.
The blocked unit case timed out, the screen mask included the inherited bit and the worker
answered instead of taking the test signal. The aggregate blocked check returned 1.
