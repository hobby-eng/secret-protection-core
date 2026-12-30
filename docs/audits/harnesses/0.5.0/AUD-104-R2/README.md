# AUD-104-R2 controls

These checks belong to the V2 review of `586d9a7a65b769a06ff909fea0c7ea5bf85b116f` against `ac6b85d`. They run on Linux x86-64 with the repository toolchain, the locked dependencies available offline, Bash, Python 3, jq, GNU coreutils and strace with syscall injection. The paired sweep also needs a C compiler. Use a private empty directory on a local filesystem, with no user files. All sample contents are public. Run from the repository root. On the workspace machine use the Cargo and Rustup homes in AGENTS.md.

```bash
set -eu
umask 077
export WORK=$(mktemp -d "$(realpath ../tmp)/spc-r2.XXXXXXXX")
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
h=docs/audits/harnesses/0.5.0
run-capped -- bash "$h/AUD-104-R2/build.sh"
run-capped -- "$WORK/separated"
run-capped -- "$WORK/listing"
run-capped -- "$WORK/model"
run-capped -- "$WORK/timer" plain
run-capped -- "$WORK/timer" after
```

`build.sh` builds the library and the original R1 probe. It uses `controls.py` to compile seven small programs against the same library or against selected functions. Source hashes guard the selected lines. These programs leave the checkout intact.

- `separated` uses the R1 public calls and checks each injection between the markers for the second save. A refused parent lookup must stop before the writer and its flush. A flush refusal with a reachable writer gives three warnings while the first file is away, then none in the trial where it returns. The original `refusals` program combines both refusals. On this revision its second injection reaches a later cleanup, and its trace check at line 136 rejects the run. Keep that trace out of the count of bad saves.
- `listing` supplies a single directory entry to the Unix matching code. It expects `[There, There, Untold, Not, Not]` with either a known FAT type or a failed type query. With a stale number and no creation time the separate granted-folder predicate returns false. This characterizes the limit of a writer renaming a file. It does not simulate a whole Android device.
- `model` expects the sequence test to reject a missing warning following a rename and a flush refusal. The message includes `forgotten`.
- `timer` runs the Unix cancellation test with no added pause or a pause after setting the flag. Its output separates the time since the setter reached the store from the time charged by the test.

## Negative controls

Run these individually. Each exited 101 in R2. Inspect the reason each time. A different panic or a build failure supplies no evidence.

```bash
run-capped -- "$WORK/timer" before
run-capped -- "$WORK/estimate"
run-capped -- "$WORK/turn"
mkdir -p "$WORK/trial/home"
(cd "$WORK/trial" && run-capped -- "$WORK/early" granted renames back)
```

The first three show how a test can reject a good result. `before` delays only the setter for three seconds. Scheduling affects the observed times. `estimate` supplies a valid positive figure with a missing independent usage sample followed by a valid pair. Only one sample is consumed. `turn` supplies a 300 ms mutex lifetime inside a 400 ms observation gap with a 1.5 s deadline. The policy rejects that gap. Both Windows controls run the decision code with synthetic inputs on Linux. Neither calls a Windows API. `early` checks a different point. It makes the writer return before creating a file. The corrected baseline must reject this with `NOT AS PLANNED`.

## Paired filesystem checks

```bash
run-capped -- bash "$h/AUD-104/every.sh"
SPC_FAT=1 SPC_UNDATED=1 run-capped -- bash "$h/AUD-104/every.sh" pairs
```

Expect zero wrong answers. The number of system calls depends on the directory and host. The shim changes filesystem answers and suppresses creation times. The separate listing control supplies the changed file number. See [the original sweep](../AUD-104/README.md) for its scope.
