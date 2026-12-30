# Functional controls for AUD-087

The [candidate assessment](../../../0.5.0.md#aud-087) reviewed `83e6c12cfb722b107a2baee1f464883a7d6d6a14`. These checks use synthetic names, one byte of input and child processes with private resource limits. They need Linux x86-64, Bash, Rust 1.100.1, util-linux and the dependencies in Cargo.lock.

## Guide signatures and module links

From the repository root, run `python3 -IB docs/audits/harnesses/0.5.0/AUD-087/calls.py`. This independent Python check pairs declarations with guide entries by owner and name. It normalizes whitespace, selected path prefixes and trailing commas. It expects the two platform implementations of seven folder methods. It reads the formatting used on this revision and does not expand macros or evaluate conditional compilation.

The second check counts the links inside the module table. It then moves the link to `compare.rs` to a later section in memory and checks whether a search through the rest of the file still finds it (BLD005).

## API guide matcher and standard input

Run from the repository root. Use a dedicated target directory so the probe links the library from the selected build. The first command builds the library and the integration binaries. The second appends `guide.rs` to the API test helpers in the compiler's input stream. It never changes the test file.

```sh
export CARGO_TARGET_DIR="$PWD/target/aud087-controls"
run-capped -- cargo test --locked --no-run
run-capped -- bash docs/audits/harnesses/0.5.0/AUD-087/guide.sh
```

The program prints the six matcher results. An explicit path from a different owner must never match, including when there is a space after the separator. On the reviewed revision the two spaced examples match and the final assertion fails (BLD006). A corrected matcher exits zero. The same program checks that a zero-length read returns zero without consuming a cancellation, a one-byte read reports the cancellation, and a read after reset returns the original byte (DOC004).

## Memory test roles

Use the test binary built above. Each example changes the lock limit of a child process only. Run as an ordinary account. Repeat the command for each combination of `role` (`past-the-limit`, `refused`) and `kb` (32, 64, 128).

```sh
binary=$(find "$CARGO_TARGET_DIR/debug" -type f -name 'secret_memory-*' -executable -print -quit)
role=past-the-limit
kb=32
bytes=$((kb * 1024))
run-capped -- env SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS="$role" \
  prlimit --memlock="$bytes:$bytes" -- "$binary"
```

Exit 0 means the role ran. Exit 77 with a reason means a precondition is missing. A failed assertion exits nonzero. The 32 KiB case checks whether the test tries to raise its hard limit (BLD007). The 64 KiB case for `refused` depends on whether the kernel charges secret pages at mapping time (BLD008). The 128 KiB case is the control.

The assessment also used the [AUD-076](../AUD-076/README.md) independent readers, normalization and cancellation checks and the line counter in [KIMI-AUD-085](../KIMI-AUD-085/README.md).
