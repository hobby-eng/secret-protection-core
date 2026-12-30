# AUD-092 functional comparisons

These checks use the uncommitted 0.5.0 tree based on `74d9327`. The [version record](../../../0.5.0.md#aud-092) gives its fingerprint. A checkout of the base alone lacks the changes under review. The [JSON record](../../../json/0.5.0.json) identifies the commands, logs and exact inputs. The scripts use synthetic data and temporary files.

## Run on Linux

Start in the repository root with Rust 1.100.1 and the locked dependencies available locally. Use a fresh target directory. The workspace launcher limits the load on the laptop. Run each command separately so that a reproduced failure does not suppress later checks.

```sh
h=docs/audits/harnesses/0.5.0/AUD-092
export CARGO_TARGET_DIR="$PWD/target/aud092" CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
export CPU_HOT=90 CPU_COOL=85 ACPI_HOT=90 ACPI_COOL=85
run-capped --time 17m -- cargo build --locked --lib
run-capped --time 17m -- cargo build --locked --release --lib
run-capped --time 17m -- cargo test --locked --no-run --lib
```

Set `lib` to the path of the unit test executable printed by the last command. Use the rlibs of the matching profiles. The recorded runs used the paths under Cargo's build directory.

## Terminal and clock

```sh
run-capped --time 17m -- bash "$h/../AUD-091/wait.sh" "$CARGO_TARGET_DIR/debug/libsecret_protection_core.rlib"
run-capped --time 17m -- bash "$h/end.sh" "$CARGO_TARGET_DIR/debug/libsecret_protection_core.rlib" debug
run-capped --time 17m -- bash "$h/end.sh" "$CARGO_TARGET_DIR/release/libsecret_protection_core.rlib" release
run-capped --time 17m -- python3 -IB "$h/clock.py"
```

The [earlier test](../AUD-091/README.md) needs strace. Both of its schedules found the key. The new caller starts the child on a fresh pseudoterminal. After the child reports ready, the parent either writes a single q or closes the master. On this tree both waits report true even when the subsequent read returns no character. The comparison exits 1 in both profiles.

The clock test uses the source extractor from AUD-091 and advances a local clock by the requested intervals. It checks a pause before the first Unix lookup and the last Windows sleep request. On this tree two requests exceed the budget. The Rust assertion exits 101 and the wrapper exits 1. No Windows handler runs. Review the substitutions if either function changes.

## Process identity and cleanup

```sh
case_name=swap::cgroup::tests::limits_come_only_from_the_process_own_folder
mkdir -p "$CARGO_TARGET_DIR/pid-check"
run-capped --time 17m -- env TMPDIR="$CARGO_TARGET_DIR/pid-check" "$lib" --exact "$case_name" --nocapture
run-capped --time 17m -- env TMPDIR="$CARGO_TARGET_DIR/pid-check" unshare --user --map-root-user --pid --fork "$lib" --exact "$case_name" --nocapture
trace="$CARGO_TARGET_DIR/removal.log"
run-capped --time 17m -- strace -f -k -yy -e trace=unlinkat "$lib" --exact files::options::tests::a_copy_and_a_name_that_both_stay_are_both_told --nocapture >"$trace" 2>&1
python3 -IB "$h/removals.py" "$lib" "$trace"
```

The process test passes in an ordinary process. In a new namespace the test is PID 1 and its negative example names itself. The observed exit is 101. A refused namespace or an omitted descriptor check leaves this case untested. The removal check needs an ELF executable with symbols, binutils and stack tracing in strace. It distinguishes the three successful library deletions from the two in test teardown.

## Reference results

```sh
run-capped --time 17m -- python3 -IB "$h/figures.py"
run-capped --time 17m -- python3 -IB "$h/literals.py"
run-capped --time 17m -- bash "$h/portable.sh"
run-capped --time 17m -- bash "$h/lines.sh"
```

The first two scripts extract the functions under test. They compare memory limits, synthetic registry rows, property selection and device names with independent values. The portable test needs Node and the wasm32-unknown-unknown target. It calls the same module twice. The last script checks pointer coordinates, backspace and two empty saves. It builds a separate reader interface with a conditional compiler flag. Run it last because it replaces the debug rlib. All four checks exited 0.

The i686 run uses [the earlier 32-bit script](../AUD-082/linux-32.sh) with Zig, cargo-zigbuild, a 32-bit runtime and `EVIDENCE` set to a fresh directory. Verify that the build log lists eight test executables and that each has a completed run. The mounted-volume tests need real fixtures and were left out here.

## Main test runs

Follow the [three main suites](../AUD-091/README.md#main-suites) with the target directory above. The local runs used the name `spc-abort-092` for the preserved example and the corresponding path in `SECRET_PROTECTION_CORE_ABORT_EXAMPLE`. The launcher waits 25 seconds before each worker executable. A separate sampler collected timings. Neither tool changes a timeout inside a test. The additional runs below used no runner override.

```sh
run-capped --time 17m -- cargo test --locked --release --lib -- --nocapture stack:: os::registers
run-capped --time 17m -- strace -f -qq -e trace=ioctl -o "$CARGO_TARGET_DIR/terminal-io.txt" "$lib" os::unix::terminal --test-threads=1
```

The terminal trace included TCFLSH. The source and ioctl exclusions in the terminal step of the CI workflow matched no lines.

For the 32-bit checks put Zig 0.17.1 and cargo-zigbuild on PATH. The generated linker path depends on the build. Use the script with a new log directory and its matching compiler wrapper.

```sh
export EVIDENCE="$CARGO_TARGET_DIR/records32"
export CARGO_ZIGBUILD_CACHE_DIR="$CARGO_TARGET_DIR/zigbuild"
export ZIG_LOCAL_CACHE_DIR="$CARGO_TARGET_DIR/zig-local"
export ZIG_GLOBAL_CACHE_DIR="$CARGO_TARGET_DIR/zig-global"
run-capped --time 17m -- bash "$h/../AUD-082/linux-32.sh"
wrapper=("$CARGO_ZIGBUILD_CACHE_DIR"/cargo-zigbuild/*/wrappers/*/zigcc-i686-unknown-linux-gnu*.sh)
export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="$wrapper"
run-capped --time 17m -- cargo test --locked --doc --target i686-unknown-linux-gnu
run-capped --time 17m -- cargo test --locked --release --target i686-unknown-linux-gnu --lib -- --nocapture stack:: os::registers
```

The ordinary i686 count includes the separately run doctests. The release stack subset is listed separately. The three full host profiles include their own doctests.
