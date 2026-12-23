# SPC client checks for AUD-077

These programs check ordinary input, output, documentation and test behavior at `e4df106f5fcb268948c648700f99d3b0c4503113`. Run from the SPC root on Linux as an ordinary user with the repository toolchain, Python 3, a local filesystem that honors Unix modes and the workspace environment. Use fresh fixture paths. All characters and files are synthetic. The terminal driver creates a new pseudo-terminal for each child and never reads a person's terminal. The command case signals only its own waiting child.

## Client programs

The compiler driver uses the library and dependency directories named by each Cargo build. Use the matching log immediately after that build. A later build can replace the library at the same path. The three example modes type-check the Rust fences from README, API and TECHNICAL without executing them.

```bash
set -eu
h=docs/audits/harnesses/0.5.0/AUD-077
mkdir -p target
d=$(mktemp -d "$PWD/target/aud077-XXXXXXXX")
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
capped() { run-capped --mem 2900M --time 15m -- "$@"; }
capped cargo build --locked --lib --message-format json >"$d/lib.log"
for mode in contracts readonly events default; do
  capped python3 -IB "$h/examples.py" "$mode" "$d/lib.log"
done
mkdir "$d/files" "$d/lookup"
capped env PUBLIC_TRIAL="$d/files" target/aud077-contracts --test-threads=1
capped cargo build --locked --lib --features fault-injection --message-format json >"$d/feature.log"
capped python3 -IB "$h/examples.py" feature "$d/feature.log"
capped env RUSTFLAGS='--cfg fuzzing' cargo build --locked --lib --message-format json >"$d/cfg.log"
capped python3 -IB "$h/examples.py" fuzz "$d/cfg.log"
```

The four contract tests must all run and pass. They enumerate Unicode scalar values for the keystroke representation, compare each editing step with a string model, try truncation at every offset in six strings and exercise normal saves, retries, directory trials and reservations. Example checks require at least one block and zero compiler failures per mode. The last mode compiles an interface only.

Run these assertions separately so each status is visible. A mismatch exits with a nonzero status. See the report for discrepancies at this revision.

```bash
capped env PUBLIC_TRIAL="$d/lookup" target/aud077-readonly
```

The read-only parent distinguishes an existing name from a missing name under two option settings. The expected errors are AlreadyExists and PermissionDenied respectively. The program restores its fixture's permissions and checks its files.

```bash
capped python3 -IB "$h/events.py" target/aud077-events
```

Each case runs eight times. After a terminal restore, the next reader should receive both the letter and the newline whether the previous call was waiting for readiness or reading a character. After a suspension request, a normally exiting command that never stopped should leave that request pending. The synchronization markers establish when the restore completed and when the request was registered. The timing of a waiting system call can vary.

## Terminal test repetition

```bash
for profile in debug release; do
  flag=
  if [ "$profile" = release ]; then flag=--release; fi
  capped cargo test --locked --no-fail-fast --lib $flag >"$d/$profile.log" 2>&1
  binary=$(sed -n 's|.*Running unittests src/lib.rs (\(target/[^)]*\)).*|\1|p' "$d/$profile.log")
  capped python3 -IB "$h/repeat.py" "$binary"
done
```

Both runs require 50 out of 50 passes, one named test each time, and the same executable digest before and after. A missing test, timeout or failed assertion is an error. For the release build of the two standalone checks, add `--release` to `cargo build --locked --lib --message-format json` and rebuild both clients with that log. Run the resulting target/aud077-events-release and target/aud077-readonly-release programs in the same way. The driver sets the release panic strategy and optimization level. Use another fresh lookup directory.

The earlier [pipe, API inventory and normalization checks](../AUD-076/README.md) have their own instructions. This round used the same inventory reader on the tag, the previous round and this candidate. The normalization comparison has a 19 second deadline with one second for termination.
