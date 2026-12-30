# Functional checks for AUD-095

The [review](../../../0.5.0.md#aud-095) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094. The [machine-readable record](../../../json/0.5.0.json) has its fingerprint, the commands, the results and what was left out. The scripts are those of the audit, unchanged. They use public test data and need Linux, Python 3 and the toolchain of the workspace.

## Prepare

Run from the root of the repository. `E` is a new directory on a disk, by its real absolute path. The scripts read the build messages there and write their programs into it.

```sh
set -euo pipefail
D="$PWD/docs/audits/harnesses/0.5.0/AUD-095"
export E=/absolute/path/of/a/new/directory CARGO_NET_OFFLINE=true
cp "$D"/*.rs "$E/"
cargo build --locked --lib --message-format=json > "$E/build.jsonl"
```

## What stayed after a save, and another drive at its path

```sh
python3 -B "$D/public-volume.py"
python3 -B "$D/trial.py"
```

Both compile the library with one more test and run it in two private folders, one in `E` and one in `/dev/shm`. `E` must therefore lie on another file system than `/dev/shm`. The first leaves an empty file or folder of a refused save, the second one of `try_folder`. Each moves the folder away and shows nothing, or the other folder, at its path. No drive is pulled out.

A line gives the case, then how many paths `remove_left` returned, whether the thing was still there, how many paths the next call returned with the first folder back, and whether anything remained. On the state reviewed the lines `mode=other` say `reported=0` and `remains=true`, and the script ends with an exit code other than 0 (AUD-095-API001). With the fix they say `reported=1`, `retry=0` and `remains=false`, and it ends with 0.

## The reader of the guide's fields

```sh
python3 -B "$D/field_cases.py"
```

It puts four examples into the check `a_field_is_looked_for_beside_its_own_variant` of `tests/api_description.rs`, first as committed in `HEAD`, then as in the working tree. The expected numbers of missing fields are 1, 1, 0 and 1. The exit code is that of the working tree. The state reviewed gives 0 for the first (AUD-095-BLD001). The script fits that state alone: since the reader has a file of its own, the second half ends with 1 from the compiler, `couldn't find file`, and says nothing about the finding. The check in `tests/api_description.rs` holds the four examples itself now.

## The abort while the screen writes

This one fits only the state reviewed. The example was rewritten for AUD-094-BLD012, and there the script stops at its first assertion. The check itself reports a failed set-up since.

```sh
cargo build --release --lib --locked --message-format=json > "$E/optimized.jsonl"
cargo test --locked > "$E/local-debug.log" 2>&1
python3 -B "$D/abort-real.py"
```

It builds `examples/abort_on_panic.rs` as it is, with an error of its set-up, and without the thread that writes, and gives each to the check of `tests/isolation/main.rs`. The check should pass for the first alone. On the state reviewed it also passes for the second, and the script ends with `stopped accepted an unrelated setup panic`.

## A doubt that was no finding

`quota-sweep.rs` asks whether one more locked page changes what `tests/support/secret_pages.rs` tells of secret memory. It needs a kernel with `memfd_secret` and takes the limit in pages. Run it while no other program of the same user holds secret memory: on Linux 7.0 the pages of one that did counted toward this limit, and the control failed.

```sh
LIBC=$(python3 -c 'import json,os; print(next(f for row in map(json.loads,open(os.environ["E"]+"/build.jsonl")) if row.get("target",{}).get("name")=="libc" for f in row["filenames"] if f.endswith(".rlib")))')
rustc --edition=2024 --extern "libc=$LIBC" --crate-name quota -o "$E/quota-sweep" - < "$D/quota-sweep.rs"
for n in 2 3 4 5 6 7 8 16; do "$E/quota-sweep" "$n"; done
```

From three pages on all three answers were `true`. With two pages, the control itself gets no secret memory.
