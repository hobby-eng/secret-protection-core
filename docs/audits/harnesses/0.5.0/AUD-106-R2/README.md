# AUD-106-R2: what the texts of release 0.5.0 say, held against runs

These scripts belong to a small check of repairs that changed only texts. The guide had promised that a first Ctrl+C
leaves a worker's call as it is. In a command that a program runs with `run_passing_stop_signals` this does not hold
on Unix: the terminal sends the key's signal to the command, and the program passes its own on. The guide now says so.
It also says what a save leaves behind whose program is killed. The scripts count both, prove that nothing but
comments changed in `src/`, and compare the numbers in `docs/COVERAGE.md` with the measurement. One step of the CI
workflow changed with these texts; `step.py` runs its script against calls that fail.

Run everything from the root of the repository, on Linux x86-64, with a new folder on a disk (not a tmpfs):

```sh
bash docs/audits/harnesses/0.5.0/AUD-106-R2/run.sh ../aud106-r2-work [COVERAGE]
```

It takes about a minute and ends with `exit 0`; a check that fails is named with `FAILED`, and the exit code is 1.
Needed are the Rust toolchain of the repository with its crates already fetched, Python 3 (written with 3.14) with
PyYAML, strace, bash and util-linux (`setsid`). No root, no network, only made-up bytes. `COVERAGE` is a folder with
`coverage.json` and `tests.log` of a kept measurement; without it `texts.py` checks only what the repository itself
tells. The variables `TREE`, `OLD`,
`RELEASED` and `RUNS` are explained at the head of `run.sh`.

| Script                     | What it checks                                                                                                                                                                                                                                            | What to expect                                                                                                                                                          |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `probes/`                  | Three small programs built against the source: `keys`, `saves` and `tokens`.                                                                                                                                                                              | They build.                                                                                                                                                             |
| `probes/src/bin/tokens.rs` | The tokens of every file in `src/` before and after, without comments, by `proc-macro2`.                                                                                                                                                                  | `0 files whose tokens differ`, exit 0; 1 at any other change, as `true` in place of `false`.                                                                            |
| `strip.py`                 | The same by a lexer of its own that drops comments.                                                                                                                                                                                                       | `0 that differ`, exit 0.                                                                                                                                                |
| `texts.py`                 | The hash of the measured source, every number of `docs/COVERAGE.md` and `README.md`, every link inside the repository, the dates.                                                                                                                         | Each line `holds`, exit 0. On the commit before it exits 1.                                                                                                             |
| `keys.py`                  | 24 cases on a pseudo-terminal, 20 runs each: how many signals one key or one `kill` becomes in the command, and what `Worker::call_cancellable_by_repeat` makes of them.                                                                                  | Each line `as told`, exit 0. How many of the 20 runs count two differs from run to run, as the kernel may join two signals. On one processor (`taskset -c 0`) fewer do. |
| `early.py`                 | One signal at each of the system's calls around the start of a command.                                                                                                                                                                                   | Passed on once at each, exit 0.                                                                                                                                         |
| `steps.py`                 | One signal at each instruction between the last of these calls and the wait for the command.                                                                                                                                                              | Passed on once at each, exit 0. With `twice` on a build of the release of 2026-12-26: twice at about 48 of 175, exit 0.                                                 |
| `saves.py`                 | 16 kinds of saves, each killed at every one of the system's calls that it makes, and once half way through its bytes: what lies there, and what `remove_left` answers in a new process.                                                                   | A list for each kind, `0 kinds not as told`, exit 0.                                                                                                                    |
| `step.py`                  | The step of `ci.yml` that saves on FAT32 and exFAT volumes on macOS, run here with stand-ins for `hdiutil`, `cargo`, `sleep` and `sync` that fail as told: a call that is busy for a while must not end it, one that keeps failing or a failed test must. | `14 cases, 0 otherwise`, exit 0. With `before` on the file of `e459ab9`, where one busy `create` ended the step: the same.                                              |

`saves.py` prints `.staging-X` for `.staging-` and 16 hexadecimal digits. In its kinds with "no links" strace refuses
hard links and the exclusive rename, as some FUSE file systems do, so that `reserve_name` has something to do: there
an empty file or folder can stay at the name itself.
