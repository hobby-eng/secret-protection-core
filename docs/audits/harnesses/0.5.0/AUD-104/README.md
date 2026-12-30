# Functional controls for AUD-104

These checks target `1cdb561b585e463deef5700fd0ba0e2987345297` on Linux x86-64. Use the workspace toolchain, an ordinary local filesystem with stable file numbers and a fresh, private scratch folder. All payloads are public literals. Run from the crate root. The workspace launcher accepts the commands below individually.

```sh
export WORK="$(mktemp -d ../tmp/spc-controls.XXXXXXXX)"
export WORK="$(realpath "$WORK")"
D=docs/audits/harnesses/0.5.0/AUD-104
run-capped --time 10m -- bash "$D/files.sh"
run-capped --time 10m -- bash "$D/check.sh"
run-capped --time 2m -- bash "$D/model.sh"
run-capped --time 2m -- python3 -IB "$D/phase.py"
```

`every.sh`, added with the repairs, is for any revision: see [below](#every-call). The scripts keep traces and test directories under `WORK`. The file controls require Linux strace with syscall error injection, Bash, jq and the locked build inputs. Run each case separately. A nonzero exit requires reading the failed assertion and checking that the intended operation ran.

## File results

`files.sh` builds the default library and links `leftover.rs` against the libraries Cargo reports. `io.sh` starts a fresh process and directory per trial. It first checks that a cancellation can win over an absent staging name. Then it runs a control followed by three one-error trials for each row.

| Case | Single changed result | What must hold |
| --- | --- | --- |
| `fill` | The first identity read of the open file returns EIO | The public bytes at the new name require LeftCopy. |
| `beside` | The first identity read of the staging name returns EIO | The same rule applies to the file staged beside its destination. |
| `retry` | The second save on the same volume receives a flush refusal | After the first file returns to its old name and the library removes it, three more observations must omit it. |

On the audited build, both rename controls report `LeftCopy` with `WriteZero`. Their six one-error trials instead return only `Io(WriteZero)`. In the retry control the three cleanup calls all return empty lists. All three one-error trials return the absent path each time. The expected summary at this revision is `Unmet expectations 9 of 9`, exit 1.

Check the traces before interpreting a later build. The first two controls identify the registration read by its flags and requested fields. The retry control expects the two earlier directory confirmations, the second save's flush and the final removal confirmation, in that order. The ordinal may change when the implementation changes. If creation now fails earlier, check separately that every created entry is accounted for. The original writer must have run for the rename assertion to apply.

## Test controls

- `check.sh` builds with all features. It checks every waiting and delayed-key result from the AUD-103 collector, compares the two writer outcomes and compiles the current fault-injection example. Replacing only the function name must produce E0425. The original example must compile. The AUD-103 collector lets its signal through itself since the repairs, so the mask that the script is started with no longer matters.
- `model.sh` compiles the audited definition of the sequence model and the unchanged methods it needs, with a minimal representation of the mount fields. For the two legal listings it expects no objection. It then omits the replacement from a synthetic listing with stable, distinct file numbers. The model should object under both clocks. At this revision it overlooks the loss with second-resolution timestamps. This tests the model alone.
- `phase.py` loads only two parser functions from the historical delayed-key helper. It supplies an immediate-key failure at the same test label. Crediting it to the delayed phase fails the assertion. No build or test from that helper runs.

The version record includes the remaining compiler, memory-limit, signal-mask and target checks. Ignore results from a different revision when confirming a repair.

`io.sh` finds its call by the flags of one `statx`, and `model.sh` cuts the model out by its line numbers, both as `1cdb561` has them. The repairs changed both, so these two and `files.sh`, which runs the first, stay with that commit.

## Every call

```sh
run-capped --time 5m -- bash "$D/every.sh"
```

`every.sh` asks the question of `files.sh` for every system call instead of one, and of any revision, as it looks at the result alone. It builds the default library with `every_call.rs` and runs `every-call.sh` with that program. This one saves in six ways: a file and a folder through a private folder, both staged beside the name, a granted folder that is filled, and a reserved name. The writer works, fails, or renames what it writes and fails. A first run of each lists the file calls that the library makes while it saves and cleans up. Then each of them fails once with EIO, one per run, in a new folder and process.

After each run the program looks at the folder itself: whatever of the save lies there was told, a save said to be done is whole and alone, and once what the writer renamed is back at its name, a cleanup removes it and names it no more. A line names each call after which that is not so, and the last one counts them. Exit 0 means none. At the audited commit it is 5 of 1789, exit 1: three times FUN001 and twice FUN002. With the repairs it is none. It takes about 15 seconds on eight cores with the build.
