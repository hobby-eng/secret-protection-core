# AUD-106-R1 cancellation and Windows test controls

Run from the repository root with Rust 1.100.1 on Linux x86-64 and the workspace Cargo and Rustup homes. The checkout must have the seven proposed edits above `586d9a7a65b769a06ff909fea0c7ea5bf85b116f`. The inputs are pinned by hash. The two scripts reuse the neighbouring AUD-104-R1 and AUD-104-R2 generators. The old test comes from `git show` and the current one from the working files. No checkout is switched.

```sh
export WORK="$(mktemp -d "$(realpath ../tmp)/spc-106-r1.XXXXXXXX")"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
here=docs/audits/harnesses/0.5.0/AUD-106-R1
run-capped -- bash "$here/build.sh"
```

Run each case separately, for example `run-capped -- "$WORK/timer" gap`. Exit 101 in the table means a specific assertion fired. Read the assertion before counting the result. Unrelated failures and timeouts do not count.

| Program    | Argument                   | Observed on the reviewed files                                                                                             |
| ---------- | -------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `prior`    | `plain`, `after`           | 0. A prompt return passes even if the setter then waits three seconds.                                                     |
| `prior`    | `before`                   | 101. A three-second pause before setting the flag made a prompt cancellation look slow.                                    |
| `timer`    | `plain`, `before`, `after` | 0. The false alarm is gone.                                                                                                |
| `timer`    | `slow`                     | 101. A deliberate 2.5-second delay inside the wait exceeds the two-second bound.                                           |
| `prior`    | `gap`                      | 101. The old test notices the slow wait.                                                                                   |
| `timer`    | `gap`                      | 0. The same delay goes undetected if the setter pauses for three seconds between updating the flag and recording the time. |
| `estimate` | none                       | 0. A missing comparison sample gets a retry. Out-of-range values end the check immediately.                                |
| `turn`     | none                       | 0. The observer sees the turn on attempts one, two and four for each budget.                                               |
| `turn`     | `never`                    | 101. The observer never saw the turn.                                                                                      |

The timer uses a real pipe and poll. Only generated test code delays the return. The Windows checks exercise the decision logic with scripted observations on Linux. Windows process, memory and scheduling behaviour still need a native run.
