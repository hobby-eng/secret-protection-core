# Functional checks for AUD-096

The [review](../../../0.5.0.md#aud-096) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094 and AUD-095. The [machine-readable record](../../../json/0.5.0.json) has its fingerprint, the commands, the results and what was left out. The scripts are those of the audit, unchanged. They use public test data and need Linux, Python 3 and the toolchain of the workspace.

Three of the four take parts out of the sources by their text and expect the faults of the state reviewed. They fit that state alone: on the repaired one they stop with an error, as said below. The checks of the repaired state are the tests that the register names.

## Prepare

Run from the root of the repository. `E` is a new directory on a disk, by its real absolute path. The scripts write their programs into it.

```sh
set -euo pipefail
D="$PWD/docs/audits/harnesses/0.5.0/AUD-096"
export E=/absolute/path/of/a/new/directory CARGO_NET_OFFLINE=true
cp "$D"/*.rs "$E/"
cargo build --locked --lib --message-format=json > "$E/build.jsonl"
```

## A folder that goes twice, on Windows

```sh
python3 -B "$D/win-model.py"
```

It takes the decisions of `remove_left` for Windows out of `src/files.rs` and `src/os/windows/place.rs` and runs them on Linux with made-up answers of the system. Nothing of Windows runs. A line gives the case, how many paths the call returned, how many it keeps for the next call, and whether the file is still there. On the state reviewed the line `mode=twice` says `left=0 retry=0 original_exists=true`: the file is there and forgotten (AUD-096-API001). The script expects exactly that and ends with 0. On the repaired state those functions are elsewhere, and it stops with `substring not found`. There `what_stayed_is_not_forgotten_however_its_folder_comes_and_goes` tries every look on Windows itself.

## Three answers of the checks

```sh
python3 -B "$D/probes.py"
```

It compiles parts of the tests with one more case each: the reader of the guide's fields (AUD-096-BLD014 and BLD015), the control of logind (AUD-096-BLD010) and the reason for which a scope is left out (AUD-096-BLD012). It expects the wrong answers and ends with 0 on the state reviewed. On the first repaired state its first case failed, as the reader missed the field in all three texts. Since the reader has a file of its own, the case no longer compiles, and the script ends with 1 before it asks anything.

## A folder's name given twice, and a time taken late

```sh
python3 -B "$D/reuse.py"
```

It runs the helpers of the tests alone. On the state reviewed the first line says `reuse=true unrelated_handle_reported=true` (AUD-096-BLD002). The second shows a wait of 98 ms that the clock outside the helper takes for more than 100 ms (AUD-096-BLD004). On the first repaired state the first line said `false` twice, and the script stopped there with an assertion. The helpers have changed since, and it ends with 1 from the compiler, with no line at all.

## What stayed after a save, and another drive at its path

```sh
python3 -B "$D/strict-volume.py"
```

It compiles the library with two more tests and runs them in two private folders, one in `E` and one in `/dev/shm`. `E` must therefore lie on another file system than `/dev/shm`. This is the case of AUD-095-API001 in a stricter form. It passes on the state reviewed and on the repaired one: the lines `mode=absent` and `mode=other` say `reported=1`, `retry=0` and `remains=false`, and the script ends with 0.
