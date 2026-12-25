# Checks of AUD-083

They show three findings of [AUD-083](../../../0.5.0.md#aud-083), at the audited commit `a34da96cad98d0dd790d753038a61634427c54bf` and after the fixes. The audit found the first by a simulation alone. They run on Linux x86-64 from the repository's root with Rust 1.100.1 and Python 3.9 or later, need no root rights and use synthetic data. Each ends with 0 only where every check passed.

| Program | What it shows | At `a34da96` | After the fixes |
| --- | --- | --- | --- |
| `second-name.sh` | FUN001 on a real mount. It takes AUD-082's FUSE server `path_fuse.py` with that audit's `own_numbers.patch` and `deny_second_name.patch` from here: each name of a file has a number of its own, and a second name is not removed while a file says so. `second_name.rs` saves there in both ways of staging, on a volume with access rights and on one without, and calls `remove_left` while the removal is refused, once it is allowed, and with another file put at that name. Needs `fusermount3` and `patch` | exits with 2: `remove_left` does not name what stays | exits with 0 |
| `streams.py` | BLD001. It runs the worker tests with `/dev/null`, a terminal and a terminal's controller as standard input | exits with 101 for the controller | exits with 0 |
| `no_unshare.py` | DOC001. It runs a program that may not call `unshare`, as in a sandbox | the test of the limits passes and says `not checked here:` on standard error, where the instructions name `skipped` | the same line, which the instructions now name |

```sh
docs/audits/harnesses/0.5.0/AUD-083/second-name.sh
cargo test --locked --no-run
python3 docs/audits/harnesses/0.5.0/AUD-083/streams.py <worker program>
python3 docs/audits/harnesses/0.5.0/AUD-083/no_unshare.py <library test program> limits_come_only_from_the_process_own_folder
```

`cargo test --no-run` prints the paths of both programs, those of `tests/worker.rs` and `src/lib.rs`. `LIBRARY=<folder> second-name.sh` checks the library of another checkout, such as one at `a34da96`.
