# AUD-062 public API probes

AUD-062 is not an audit with a verdict of its own. It is the local evidence set that Codex
collected on `3c64399b9166143c89435e8f55dd7209d1808929`, the commit [AUD-063](../../../0.5.0.md#aud-063)
reviewed, before that audit's report: the same tracked bytes, probed through the public API
of the crate. AUD-063 and AUD-064 cite its results; the AUD-064 regression script builds this
program in place.

The program runs one mode per process and exits non-zero when a check of that mode fails.
Among its modes: `pipes`, whether a command run through `run_passing_stop_signals` sees the end
of its piped input; `restart`, whether a literal `${…}` argument survives the no-swap restart;
`window`, the reach of `enter_for_window` with a second thread alive; `count`, whether an empty
read counts a buffer as unlocked; `c1`, an 8-bit string terminator split across writes; and the
census of mappings, terminal keys and sessions, a worker's answer, a saved file, memory limits,
text normalization and strict work, in `src/main.rs` and `src/system.rs`. Each mode uses public
bytes only.

The program pins the libc of that commit and depends by path on the checkout it sits in, so it
builds at that commit only. The folder was added later: copy it aside, check the commit out,
and put the folder back in the same place.

```sh
cp -r docs/audits/harnesses/0.5.0/AUD-062 ../aud062-copy
git switch --detach 3c64399b9166143c89435e8f55dd7209d1808929
mkdir -p docs/audits/harnesses/0.5.0
cp -r ../aud062-copy docs/audits/harnesses/0.5.0/AUD-062
H=docs/audits/harnesses/0.5.0/AUD-062
export CARGO_TARGET_DIR="$PWD/target/aud062"
run-capped -- cargo build --locked --manifest-path "$H/Cargo.toml"
run-capped -- "$CARGO_TARGET_DIR/debug/spc-audit-062" pipes
```

Replace `pipes` with another mode. A mode that passes exits 0; one that fails exits non-zero
with the failed assertion. `restart` needs a user's systemd and an argument,
`archive-${SPC_PUBLIC_TEST}.txt`, given in single quotes.
