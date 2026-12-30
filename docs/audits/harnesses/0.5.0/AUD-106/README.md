# Checks for AUD-106

The [audit](../../../0.5.0.md#aud-106) read the candidate for release 0.5.0: commit `586d9a7a65b769a06ff909fea0c7ea5bf85b116f` with seven repairs of tests and texts on top, which change nothing that the library does. This folder holds what the audit ran beside the project's own tests. For each check it says what is asked and why, how to repeat it, what came out, and what it cannot show.

Two kinds of checks lie here:

- What version 2 of the workspace's audit guide asks of every release: the test suite under tools that watch the memory, fuzzing, the dependencies, every system the library is built for.
- Additions. Some are short parts of the deep checks that version 3 of the guide keeps for a major release; they carry its number, such as CHECK-SEC-011. Others are this audit's own. The deep checks were done **in part**, and each says which part.

## Before a run

- Linux on x86-64, Bash, Python 3, a C compiler and the Rust of `rust-toolchain.toml`. What else a check needs stands beside it.
- Every command starts from the root of the repository. `WORK` is a folder on a disk, outside the repository, by its absolute path; all builds and logs go there, about 20 GB for everything.
- Nothing asks for root or for the network, and every text is made up. A release build takes up to 3 GB of memory.

```sh
export WORK=/absolute/path/of/a/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-106
```

## All runs

The exit code is the one of this audit. It is 0 where all is as it should be; the text below the table explains the others.

| Command | The question | Needs beside Rust | Exit |
| --- | --- | --- | --- |
| `bash $D/probes/run.sh $WORK/probes all` | Does each finding of the audit show, with its control? What else was tried from outside? | strace | 0 |
| `bash $D/probes/cleanup/run.sh $WORK/faults faults` | Would the tests notice a mistake in the cleanup after a failed save? | | 0 |
| `bash $D/probes/cleanup/run.sh $WORK/longer longer` | Is the cleanup right after longer sequences of steps, too? | | 0 |
| `bash $D/failure/run.sh $WORK/failure` | Panics, printed secrets, memory that runs out: [failure](failure/README.md) | binutils | 0 |
| `bash $D/machine/run.sh $WORK/machine DEEP_CHECKS VALGRIND 3` | Wipes and comparison in the compiled code: [machine](machine/README.md) | Valgrind, `deep-checks` | 0 |
| `WORK=$WORK/references bash $D/references/run.sh` | Do readers written anew agree with the library's: [references](references/README.md) | cargo-fuzz | 0 |
| `python3 $D/proofs/run.py . $WORK/proofs` | Small functions, proved for every input: [proofs](proofs/README.md) | Kani | 0 |
| `WORK=$WORK/earlier bash $D/runs/earlier.sh` | Do the faults that stopped earlier releases show again? | strace, ntfs-3g, bubblewrap | 0 |
| `python3 -B $D/runs/register.py` | Do the register of findings and its JSON agree, row by row? | | 0 |
| `bash $D/runs/asan.sh` | Does the test suite touch memory it may not? | the nightly | 0 |
| `bash $D/runs/tsan.sh` | Do two threads ever use the same memory unguarded? | the nightly | 1, see below |
| `bash $D/runs/miri.sh` | The memory code step by step in an interpreter, for four kinds of machine | the nightly with Miri | 1 twice, then 0 |
| `bash $D/runs/fuzz.sh` | Do made-up inputs break a reader? | cargo-fuzz | 0 |
| `bash $D/runs/elsewhere.sh` | Do the tests pass in the release build, on a drive, and as Android shows files? | | 1, then 0 |
| `bash $D/runs/linux-32.sh` | Are stacks and registers cleared in a 32-bit release build? | Zig, cargo-zigbuild | 0 |
| `bash $D/runs/windows-link.sh` | Do all Windows test programs build and link? | Zig, cargo-zigbuild | 0 |
| `bash $D/runs/lint.sh` | Is every target free of Clippy's warnings with the default features, and this machine with each feature alone? | the targets | 0 |
| `DEEP=DEEP_CHECKS bash $D/runs/supply.sh` | Known advisories, licences, lockfiles, each feature alone, the oldest Rust promised | cargo-deny, cargo-audit, cargo-semver-checks | 0 |
| `bash docs/audits/harnesses/0.5.0/AUD-082/package.sh` | Is the package the same, byte for byte, when it is made twice? | | 0 |
| `SIDE=.. TREE=$PWD bash $D/runs/consumers.sh` | Do the programs that use the library build and pass their tests with it? | their repositories | 1, see below |

`DEEP_CHECKS` is the path of the workspace's own tool of that name, `VALGRIND` the one of Valgrind 3.26.0.

## The additions, one by one

### Can the findings be shown, and what was tried without one? (`probes/`)

**What and why.** A finding that only stands on paper can be wrong. So each one that a program can show on Linux has a small program here that uses the library from outside, as any other would, and beside it a control: the same without the cause, where all is well. The second half are attempts that found nothing.

**Came out.** Every finding shows, every control is right. Tried without a finding, among others: 1,084 saves under every kind of name, path, access mask and writer; 974 saves in each of which one call to the system was refused, and 2,782 with an error put in; 300 starts of a worker and 200 commands, which leave no descriptor, thread or child behind; 100 ways out of a hidden password line, after which the terminal has its old settings; 26,880,864 texts through the terminal filter against a judge of its own.

**Reading the output.** `shown` is a finding, `control` a check that has to hold. Once a finding is repaired its line says `NOT SHOWN` and the exit is 1: that is the sign that the repair works. `findings` in place of `all` leaves the attempts out.

**Cannot show.** Two findings need an NFS server and a Mac beside a Samba server, and one needs Windows. They were traced in the source alone.

### The old blockers again (`runs/earlier.sh`)

**What and why.** Twelve findings of AUD-095 to AUD-101 were serious enough to stop a release, and the reviewer of this audit wrote most of their repairs. So the scripts with which those audits showed the faults ran again on today's code: a copy that the cleanup forgets, a removed copy that another program holds open, one Ctrl+Z that stops a program or a worker for good, who counts as root inside a sandbox.

**Came out.** All 14 scripts end with 0: none of the faults shows. The whole takes three minutes, so a reviewer who wrote none of the repairs can repeat it easily.

**Cannot show.** Two of the twelve have tests in the library alone and no script of their own: AUD-101-FUN008, a restore while a private screen opens, and AUD-101-FUN011, a file staged beside its name. What Windows does with a drive that comes and goes is checked by its tests on GitHub.

### Would the tests notice a mistake in the cleanup? (`probes/cleanup/`)

**What and why.** When a save fails, the library has to find and remove what it wrote, or name it. That code was repaired often. Tests that pass prove little unless they fail for wrong code. So 19 mistakes were put into a copy, one at a time, such as "take an answer that is missing for a no", and the tests ran against each.

**Came out.** Each of the 19 is named by at least one test, five of them by one alone. The search over sequences of steps then ran one step further than usual, with more kinds of drive: 81,025 sequences in 69 searches, 0 wrong answers.

**Part.** The cleanup alone. Mistakes in all of the library (CHECK-ARC-005) were not tried.

### Panics, printed secrets, memory that runs out (`failure/`, CHECK-API-006, CHECK-API-008)

**What and why.** A program that ends in the middle can leave a secret in memory or half a file on the drive, and an error message can print what it should hide.

**Came out.** 380 calls at 94 places in the library can panic or end the process. Each was traced, and no input from outside reaches one. 105 printed texts of all public types show no secret. 38 operations ran in 1,052 processes, in each of which one request for memory was refused: the secret was wiped, and each answer and file was as the guide says.

**Part.** Linux on x86-64, 38 operations. How much stack each call needs (CHECK-API-007) was not measured.

### Wipes and comparison in the compiled code (`machine/`, CHECK-SEC-011 to CHECK-SEC-013)

**What and why.** The source wipes a secret and compares it in a time that tells nothing. A compiler may drop a write that nobody reads and may turn a comparison into one that stops early. So the finished machine code was read, run under a tool that marks secret bytes, and timed.

**Came out.** The wipes are there and no instruction of the comparison depends on a secret byte, on x86-64, on ARM64 Linux and in WebAssembly. The tool reported nothing for 96 comparisons, and in 2 runs of 12 timings of a million measurements none told equal values from different ones. Each check first had to find a mistake made on purpose, and did.

**Part.** The comparison, four drops and the stack clearing; other paths of a secret are listed as not read.

### Readers written a second time (`references/`, CHECK-FUN-008)

**What and why.** Fuzzing finds crashes. It does not find a wrong answer when nothing says what is right. For the five formats with the most at stake a second reader was written from the documents alone, and both got the same inputs.

**Came out.** 2,450,474 inputs, no difference; each of five mistakes put into a copy was noticed. The normalisation of passwords agrees with Unicode's own test file in 101,950 comparisons.

**Part.** 12 of the 25 formats now have something independent to be compared with. What the fuzz targets reach (CHECK-BLD-008) was not measured.

### Proofs (`proofs/`, CHECK-BLD-009, CHECK-FUN-010)

**What and why.** A test tries some values; a proof covers all of them within stated bounds. The tool Kani did so for small functions that pack several values into one number, as a lost bit there would claim a protection that is not there.

**Came out.** All 12 proofs hold, and each fails when its function gets a mistake. 30 texts that the library puts together from parts can each be read in one way alone.

**Part.** 12 functions, some for short inputs only. The second half of the check on texts was not done.

### Threads that use the same memory (`runs/tsan.sh`)

**What and why.** ThreadSanitizer watches every access to memory and reports two threads that use the same place with nothing between them. Such a fault shows once in a thousand runs, on another machine.

**Came out.** No race in the library. The run still ends with 1, as it must on this code: three tests fail for reasons of the tool, which does not follow a thread started after a `fork` and changes what a stack check looks at, and there are eight reports, each read. Seven come from one test that gives a thread a table of descriptors of its own, which the tool does not know. The eighth is a handler that belongs to a test.

### The tests where they do not usually run (`runs/elsewhere.sh`, `linux-32.sh`, `windows-link.sh`)

**What and why.** The optimizer of a release build makes other code, a drive numbers files otherwise than a folder in memory, and Android tells a program less about its files. Each of the three has hidden a fault here before.

**Came out.** All tests pass in the three settings. The first run ended with 1, as the script let five tests run as on Android that are meant for Linux alone; it leaves them out now, and the second run ended with 0. The nine Windows test programs build and link with no warning; Windows itself runs them on GitHub.

### The interpreter (`runs/miri.sh`)

**What and why.** Miri runs the code step by step and stops at anything the language does not define, also where a real machine gets away with it.

**Came out.** 31 tests each on x86-64, on 32-bit x86, on s390x, whose bytes stand in the other order, and under a second set of rules: no fault. A fifth group of 21 tests, which touch no memory of a secret, did not end in ten minutes, so the first run ended with 1. Each of them then ran by itself for two minutes at most: 15 end without a fault, three go through more texts than the interpreter gets done, and three call `pthread_getattr_np`, which it does not know. The second run, which took those three for failures, ended with 1 as well; the third names them and ended with 0.

**Cannot show.** Miri knows no guarded pages, so the buffers for secrets are out of its reach.

### What the library is made of (`runs/supply.sh`, CHECK-BLD-010)

**Came out.** No known advisory among 1,711 for the 22, 28 and 17 dependencies of the three lockfiles, which agree with one another. The library builds with each feature alone and with Rust 1.100. The sources of 30 packages match their checksums, and the direct dependencies were read, but for the declarations of `libc` and `windows-sys`. The comparison of the interface with 0.4.1 asks nothing, as 0.5.0 may change it.

### The programs that use it (`runs/consumers.sh`)

**What and why.** A new version is of use only if the programs can take it. Each was copied, the library's version replaced by the audited source, built, and its own tests run. The repositories themselves are not touched.

**Came out.** `reed-solomon-core`, `mhfe_core`, `mhfe`, `stego-core`, `mnemocode` and three browser modules build without a change. `stegocode` and `medley` need `libc` 0.2.192 in place of 0.2.191 and one line, as `Options::limit_memory` takes a `u32` now. With that both build, and 2,215 tests of the seven programs pass, none fails. A fourth browser module, `recovery-envelope-wasm`, does not build here with the old library either: the C code of its `secp256k1` calls a function without declaring it. With that error lowered to a warning it builds with both. The runs with 1 are those before that line and that warning, and two that ended at the script's limit of time, whose missing tests ran afterwards.

### The calls as somebody in a hurry uses them (CHECK-API-009)

**What and why.** A call can be right and still easy to use wrongly. A reader wrote small programs as a hurried author would, from the README and the guide alone.

**Came out.** No call answers wrongly. Two sentences of the README lead to less than a reader expects (AUD-106-DOC005). Several answers can be dropped without a warning of the compiler, among them the one that says that a password was cancelled: an improvement that the report names. The programs of the workspace keep every one of them.

**Part.** The calls of the README and the guide; there is no table of every public item.

## What was left out

Of the deep checks of version 3: the specification against the code sentence by sentence (CHECK-FUN-009), the stack that each call needs (CHECK-API-007), mistakes put into all of the library (CHECK-ARC-005), the assumptions between the modules (CHECK-ARC-006), and the reach of the fuzz targets (CHECK-BLD-008). The report says what else stayed open.
