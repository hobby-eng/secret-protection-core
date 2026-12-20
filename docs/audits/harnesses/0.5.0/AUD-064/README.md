# AUD-064 regression checks

The baseline is `3c64399b9166143c89435e8f55dd7209d1808929` plus the local fixes
listed in the AUD-064 source manifest. The wait probes need a Linux host on which
SPC uses `waitid` with a pidfd and reaches the second call.

Run `bash docs/audits/harnesses/0.5.0/AUD-064/regressions.sh` in the repository root.
Use the workspace toolchains, public fixtures, an interactive user's Linux session
with a systemd user manager and swap permitted in the parent, GNU timeout, strace
with syscall injection, prlimit, procfs and a local filesystem supporting no-replace
renames. The script uses the adjacent AUD-062 and AUD-063 sources in place. The
restart case runs with any systemd-run that starts a user scope.
Launch the script outside a no-swap scope. Its build commands use run-capped.

A successful run returns zero. Both injected wait failures must leave no child to
collect. A session leader must keep its terminal after either a successful or a
denied session lookup. The denied lookup must yield `Unknown` without an attempt to
detach. A literal environment reference must survive the restart. The AUD-063
contract and edge tests, worker exchange and zero-lock-limit accounting must pass.

Run the normal tests with the separately built abort example as specified in
AGENTS.md, including the release profile. The worker test compares an ordinary
exec with worker startup and checks descriptor state in the parent. The clearing
tests first establish that the observer sees uncleared frames or registers.
The WebAssembly counterpart runs in Node via `wasm/run.mjs`. Follow AGENTS.md for
the bounded sanitizer fuzz runs, including `mappings`. Never infer runtime results
on another operating system from a cross-target lint.
