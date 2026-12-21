# AUD-068 checks for secret-protection-core 0.5.0

These checks use only public strings. They were run against `a7b2e9f124149419b6ea11d3b9a1170bc6b7997e` with Rust 1.100.1 on Linux x86-64. The source under review predates this folder. Keep the probes available when checking that revision. Run from the crate root with the workspace Cargo and Rustup homes and `run-capped` on PATH. The checks need the default library, a kernel that reports `x86_Thread_features`, a zeroable per-process lock limit and a writable scratch directory. They never change system settings.

## Public API checks

Build once in the test environment. Cargo layouts can place dependencies under either `deps` or individual build directories. Keep the scratch path in the same Bash session.

```bash
set -euo pipefail
h="$PWD/docs/audits/harnesses/0.5.0/AUD-068"
out="$(mktemp -d "$(realpath ../tmp)/spc-check.XXXXXX")"
run-capped -- cargo build --locked
paths=(-L dependency=target/debug/deps)
for path in target/debug/build/*/*/out; do
  if test -d "$path"; then paths+=(-L "dependency=$path"); fi
done
run-capped -- rustc --edition=2024 "$h/probe.rs" "${paths[@]}" \
  --extern secret_protection_core=target/debug/libsecret_protection_core.rlib -o "$out/probe"
```

Run the four cases in fresh processes. Run each line separately when investigating a failure. The file cases need new, empty directories.

```bash
prlimit --memlock=0:0 -- "$out/probe" eof
"$out/probe" name
mkdir "$out/private" && (cd "$out/private" && "$out/probe" private)
mkdir "$out/publish" && (cd "$out/publish" && "$out/probe" publish)
```

Exit zero means the assertion held. On the reviewed revision each process exited 101. In `eof` a deliberate panic after successful EOF is caught. The failure is the subsequent change in the unlocked counter. In `name` the kernel truncated a multibyte name and the API returned `Unknown` despite an available field. For the file cases read `result.txt` in each directory. The saved file should contain just `public`. The reviewed code saved `diagnosticpublic`. The probes close standard streams only inside their own processes.

## ARM64 ABI check

With the four targets installed, inspect the C clobber list in the generated intermediate representation. The probe contains no executable assembly instructions. It measures what the compiler permits a C call to overwrite, not the contents of a register.

```bash
set -euo pipefail
for target in aarch64-unknown-linux-gnu aarch64-linux-android aarch64-pc-windows-msvc aarch64-apple-darwin; do
  rustc --target "$target" --edition 2024 --crate-type lib --emit=llvm-ir "$h/abi.rs" -o "$out/$target.ll"
  if [[ "$target" == aarch64-unknown-linux-gnu ]]; then
    grep -q w18 "$out/$target.ll"
  elif grep -q w18 "$out/$target.ll"; then
    exit 1
  fi
done
```

Exit zero confirms the compiler distinction seen in AUD-068. The portable routine leaves x18 untouched on all four targets.
