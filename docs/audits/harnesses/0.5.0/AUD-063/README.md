# AUD-063 contract checks

The development audit covered all tracked files at `3c64399b9166143c89435e8f55dd7209d1808929`
on `draft-0.5.0`. These extra Linux checks use the adjacent checkout as a path dependency.
Keep this harness in place when testing a fix. Check the root revision separately with
`git rev-parse HEAD`. The harness was added after the reviewed commit.

Run from the repository root with the workspace toolchain homes and PATH in AGENTS.md.
Use Rust 1.100.1, the locked crates, GNU timeout and cat in /usr/bin, util-linux prlimit,
and a Linux host that can start an SPC worker. The probes use only generated public bytes,
fixed strings and empty input. No interactive terminal or private files are needed.

```sh
H=docs/audits/harnesses/0.5.0/AUD-063
export CARGO_TARGET_DIR="$PWD/target/aud063-checks"
run-capped -- cargo fmt --manifest-path "$H/Cargo.toml" --check
run-capped -- rustfmt --edition 2024 --check "$H/description.inc.rs"
run-capped -- cargo clippy --locked --manifest-path "$H/Cargo.toml" --all-targets -- -D warnings
run-capped -- cargo build --locked --manifest-path "$H/Cargo.toml"
```

Run each check separately so that an assertion failure does not hide later results.

```sh
run-capped -- env -u SECRET_PROTECTION_CORE_WORKER cargo test --locked --manifest-path "$H/Cargo.toml" --test contracts -- --nocapture
run-capped -- env -u SECRET_PROTECTION_CORE_WORKER timeout 25 "$CARGO_TARGET_DIR/debug/spc-audit-063" exchange
run-capped -- env -u SECRET_PROTECTION_CORE_WORKER prlimit --memlock=0:0 "$CARGO_TARGET_DIR/debug/spc-audit-063" accounting
```

The baseline gives four passes and four failures (exit 101). A direct child reads EOF,
while the relay times out with status 124. All 72 splits lose text after UTF-8 U+009C.
The seven-bit terminator passes all 72. Two messages overstate folder confinement and
file replacement. The other controls check 18 reader cases at six limits, CSI body lengths and a
single compatibility expansion with 32-bit arithmetic modeled in u64.

The exchange must exit zero and print the line beginning with `9 pre-cancels`. It checks
nine replies, timeout precedence, broken state and shutdown. The accounting probe prints
the deltas before a write and after it where capacity permits one. An empty loan, EOF and
empty normalization each count one buffer too soon (exit 101). An unexpected lock or
an unavailable worker is an environment failure.

Append the two extra tests to the existing source scanner in memory. Leave the tracked
test file unchanged.

```sh
cat tests/api_description.rs "$H/description.inc.rs" | run-capped -- env CARGO_MANIFEST_DIR="$PWD" rustc --edition 2024 --crate-name description --test - -o "$CARGO_TARGET_DIR/description"
"$CARGO_TARGET_DIR/description" --nocapture inventory_for_every_source_configuration
"$CARGO_TARGET_DIR/description" --nocapture owner_prefix_is_not_a_match
```

The first test prints 445 declarations in source order by file, including conditional
definitions. The second accepts the qualified positive control and fails (101) because
the matcher also accepts a longer type name. After corrections, rerun each assertion
and check for exit zero. Review the two text checks against any revised API wording.

## Additional Linux controls

Use a local filesystem that supports no-replace renames. Redirect all three descriptors
for the no-terminal test. Run these cases in their own test process so that cleanup
does not overlap a save on another thread.

```sh
run-capped -- env -u SECRET_PROTECTION_CORE_WORKER cargo test --locked --manifest-path "$H/Cargo.toml" --test edges -- --test-threads=1 </dev/null 2>&1 | cat
```

Expect four passing cases. Check the exit code with Bash pipefail enabled. These cases
exercise private directory and file permissions, collisions, a non-UTF-8 name, nested
publication, cleanup, input bounds, whole-character deletion, typed truncation, signal
codes and redirected screen queries. The filesystem case creates a private directory
exclusively and removes only its own fixtures on success.

## Job control on Linux

Use Python 3.11 or later, util-linux setsid, procfs and a shell that allows SIGTSTP.
The controller starts in a fresh session. Its only child has a separate process group,
null input and captured output. The fixture verifies its parent, group and session
before calling suspend_now. Run it through the controller.

```sh
run-capped -- cargo build --locked --manifest-path "$H/Cargo.toml" --bin job
run-capped -- setsid --fork --wait python3 "$H/check-job.py" "$CARGO_TARGET_DIR/debug/job"
```

Expect a message beginning with `Observed SIGTSTP` and exit zero. The child checks both
hidden-input modes without a terminal, verifies that a failed line read clears prior
input, installs restartable handlers and suspends its own group. The controller must
observe a real stop before resuming this child and checking its completion marker.
