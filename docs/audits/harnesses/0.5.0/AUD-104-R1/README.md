# Two refusals on one drive

Run this check from the crate root on Linux with Bash, jq and strace with error injection. Export `WORK` as an absolute path to a fresh private scratch directory. Use the workspace Cargo and Rustup homes. The check writes public samples and saves one trace per case under `WORK`. It needs no mounted image or changes to the library.

```bash
set -euo pipefail
: "${WORK:?set WORK to a private scratch directory}"
here=docs/audits/harnesses/0.5.0/AUD-104-R1
run-capped -- cargo build --locked --offline --lib --message-format=json > "$WORK/libs.jsonl"
jq -r 'select(.reason == "compiler-artifact") | .target.name as $name | .filenames[] | select(endswith(".rlib") or endswith(".so")) | [$name,.] | @tsv' "$WORK/libs.jsonl" > "$WORK/libs"
args=()
while IFS=$'\t' read -r name path; do
    args+=("-Ldependency=${path%/*}")
    if [[ $name = secret_protection_core || $name = libc ]]; then
        args+=(--extern "$name=$path")
    fi
done < "$WORK/libs"
run-capped -- rustc --edition=2024 "$here/refusals.rs" "${args[@]}" -o "$WORK/refusals"
run-capped -- "$WORK/refusals"
```

The first writer renames its file and reports an error. The test checks that the library reports the original staging path. The second save uses the same directory. A successful control trace locates its parent lookup and flush. The test checks the actual failed calls in each replay.

Each digit counts how many paths one call to `remove_left` returned. If the second save saw a flush refusal and the first file moved away, the library should keep reporting the first path. On `ac6b85d` the flush alone gives `io111`. With both refusals the check exits 1 because it gets `io000`. When the file returns to its staging name, the library can remove it and `io000` is correct.

If a later implementation stops before the second flush, check that it did so before starting the writer. Adjust the control trace for that change. A missed injection alone cannot demonstrate the repair.

## Two decisions in isolation

Keep the same Bash variables and arguments. Run the following once with `case_name=listing` and once with `case_name=model`. The generator checks the source digest before selecting lines, so any change to either input requires checking the ranges for that input again.

```bash
case_name=listing
python3 "$here/controls.py" "$case_name" > "$WORK/$case_name.rs"
run-capped -- rustc --edition=2024 -Adead_code -Aunused_imports "${args[@]}" "$WORK/$case_name.rs" -o "$WORK/$case_name"
run-capped -- "$WORK/$case_name"
```

Both final assertions fail on `ac6b85d` after their controls pass. The listing case supplies one directory entry with a changed number and an unchanged creation tick. It simulates the failure to learn the filesystem type. It does not access a physical FAT volume. The model case supplies the state of the sequence test after a rename and a refusal. It tests the assertion in that test, without exercising a save.
