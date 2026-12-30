# Command and cleanup checks for AUD-103

These Linux checks belong to [AUD-103](../../../0.5.0.md#aud-103), commit `e8aec163cf7569b075e317f82c3e0991d0e32b19`. They use a child process group, synthetic signals and public bytes. They need Bash, Python 3, the pinned Rust tools, the locked dependencies in Cargo's local cache and a writable private directory on a local file system. Run them from the package root. In the workspace, set the Cargo and Rustup homes as in the workspace instructions.

```sh
export WORK=/absolute/path/to/a/private/scratch/directory
run-capped -- bash docs/audits/harnesses/0.5.0/AUD-103/run.sh
```

Use a fresh scratch location. The script keeps a directory under `WORK` with the program, Cargo build records and the three isolated forms of the guide example. It never edits the library or the guide. Run the program through the script. Its child modes are private to the test. It lets its periodic signal through itself, whatever mask it is started with, and a run with that signal fails where none came to the thread that waited, as it would show nothing of an interrupted wait.

The script prints measurements. Exit zero means it collected them. Judge the results as follows.

- **AUD-102-FUN007.** A command stops. With no key, the job should wait a full second both in `plain` and with a harmless periodic signal in `ticks`. The second pair of runs holds the program's Ctrl+Z for 600 ms while its command gets the key immediately. Both `late` and `late-ticks` should print `no job stop`, code 8 and `Some(Interrupt)`. At the reviewed commit the first mode met this condition. With ticks the job stopped in about 210 ms and the command timed out with code 7 and no notification. The supervisor continues its own stopped job so that each run can finish.
- **AUD-103-DOC001.** Cleanup runs on another thread and completes inside the writer. When the writer succeeds, naming fails with `NotFound`. When the writer fails, the caller gets `WriteZero`. Both destinations must be absent.
- **AUD-103-BLD009.** The original guide snippet should compile. The same snippet with an invented function must fail. At this commit both compiled. Removing the test attribute from the altered snippet exposed the missing call. If the guide changes shape, update the extraction and keep the negative control.
