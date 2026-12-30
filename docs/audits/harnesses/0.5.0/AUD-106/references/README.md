# Independent references and the fuzz targets

`secret-protection-core` reads text and bytes that others choose: what a worker sends its parent, names of
files, escape sequences for a terminal, files of the kernel. Its fuzz targets throw made-up inputs at each of
these readers. A target proves something only if it can tell a wrong answer from a right one, so this part of
the audit AUD-106 asked three questions about version 0.5.0. All commands start from the repository's root;
`WORK` is an empty folder with 3 GB free, outside the repository. Needed: Rust 1.100.1 and
`nightly-2026-12-19`, `cargo-fuzz` 0.13.2, `python3`, Linux on x86-64.

| Check of the guide               | What of it was done                                                                | State                    |
| -------------------------------- | ---------------------------------------------------------------------------------- | ------------------------ |
| CHECK-BLD-007, the fuzz campaign | All 16 targets, one pass of 30 seconds each                                        | Done, at that budget     |
| CHECK-FUN-008, references        | The list of all formats; five new references; the rest named                       | In part                  |
| CHECK-BLD-008, reach             | Not measured. What the length of an input rules out was worked out without a build | Not run                  |

## Do the fuzz targets find anything?

What: every target of `fuzz/Cargo.toml`, built with AddressSanitizer, for one pass of 30 seconds, four at a
time, starting from the corpora of earlier runs. Why: a crash, a read outside a buffer or a broken promise of
a target would show here.

    WORK=<folder> bash docs/audits/harnesses/0.5.0/AUD-106/runs/fuzz.sh

It fails where a target stops with an error, runs nothing or leaves an input that broke it. Without the
project's kept corpora, which are not in the repository, a target starts from nothing and gets less far.

Came out: 16 of 16 ended cleanly, between 15,748 runs (`terminal_filter`) and 5,036,120 (`report`), no
input kept as a failure.

Cannot show: that there is no fault. One pass of 30 seconds is short: `release.yml` runs 90 seconds a target at
a release and `fuzz.yml` 30 minutes after it. Only Linux on x86-64 ran; of the code for Windows it runs the
readers that are built on every system.

## Would a target notice a wrong answer?

What: `inputs.md` lists each format and parser with what its answers are held to. Why: a target that encodes
what it decoded passes also where both misread the format in the same way, and one that skips every refusal
does not see that a valid input is refused.

Came out: of 25 formats, 8 are held to something independent by the library's own targets, 6 to a check of one
side, 4 to the library itself, 6 to examples alone and 1 to nothing. The four one-sided ones with the most at
stake got a reference here, and so did the frames and `uid_map`, whose own comparison leaves something out: a
second reader, written from the documents, that shares no code with the library.

| Reference         | Holds the library to                                                                                | Fault planted to try it                               |
| ----------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| `src/terminal.rs` | What of a program's output reaches the terminal, in the three forms of the filter, cut into pieces  | A sequence of exactly the greatest length is dropped  |
| `src/setting.rs`  | Which texts of the variable are a worker's setting, on Unix, and the pipe's name and nonce          | A setting without options is not recognized           |
| `src/frames.rs`   | Which requests and answers are taken from a channel, and with which error an answer is refused      | An answer too long is refused with another error      |
| `src/uid_map.rs`  | Which outer user ID a file of ranges gives                                                          | Each range is one ID longer                           |
| `src/cgroup.rs`   | Which folder holds the process's control group, or that none does, from two files of the kernel     | The first mount that holds the group, not the last    |

    WORK=<folder> bash docs/audits/harnesses/0.5.0/AUD-106/references/run.sh

Each reference first gives the answers worked out by hand in its `vectors`. Then library and reference get
the same made-up inputs for 30 seconds and must agree on every one. Then a copy of the library gets the five
faults of the table, and each must be noticed in the same time: a comparison that cannot fail proves nothing.
`SEEDS=<folder>` starts from the corpora of the targets of the same name.

Came out: no difference in 2,450,474 inputs, and all five planted faults noticed, the slowest after 22,243.

| Reference | Inputs    | Of the inputs kept at the end, what was compared                                             |
| --------- | --------- | -------------------------------------------------------------------------------------------- |
| terminal  | 80,830    | 29,810 writes; 2,465 of 3,992 inputs end early, where no document says how to read on        |
| setting   | 1,537,740 | All that is UTF-8                                                                            |
| frames    | 595,623   | All                                                                                          |
| uid_map   | 81,203    | 882 of 5,752 answers, 106 of them an ID; the rest is text that the kernel never writes       |
| cgroup    | 155,078   | 2,084 of 6,231 pairs of files, 353 of them with a place; the rest is no text of the kernel's |

Cannot show: that the documents are right, or that a reference reads them right where both it and the library
misread them the same way. The bits of the options and the beginning of the pipe's name stand in no
document and came from the source. Where no document says how the library reads on, the comparison
of that input stops; `inputs.md` names the places. Whether the inputs reached every branch of the references
was not measured.

## Is NFKD that of Unicode?

What: the official test file of Unicode 18.0.0 against `Nfkd`: the NFKD of all five columns of each line, and
every code point that the file does not list, which must stay as it is. Why: the fuzz target compares
with `unicode-normalization`, whose tables the library itself uses, so an error in the tables would not show.

    CARGO_TARGET_DIR=<folder> cargo run --release --locked \
      --manifest-path docs/audits/harnesses/0.5.0/AUD-106/references/nfkd/Cargo.toml -- <NormalizationTest.txt>

The file is `NormalizationTest.txt` of the Unicode Character Database 18.0.0, SHA-256
`25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3`. Before the file, the program checks that
its comparison notices a letter left composed, a ligature left whole and marks out of order.

Came out: 20,171 lines, 17,154 code points listed and 1,094,910 not; 101,950 comparisons, none off.

Cannot show: long texts and unusual orders of many marks, which the file has few of; those are the fuzz
target's part.

## How far do the targets reach?

Not measured: the coverage of each target (CHECK-BLD-008) needs a build of its own for each. One thing follows
from the source alone. No run sets libFuzzer's greatest input, neither the two workflows nor the script
above, so inputs end at 4096 bytes, as each log says. With that:

- `reader` can never fill the first buffer of `Secret::read_from`, 16 KiB, so that its check of the buffers
  after it, each twice as large, is never made (`fuzz/fuzz_targets/reader.rs`, the bound on `capacity`).
- `frames` can never send a request larger than the worker's first buffer of 4096 bytes, so that the larger
  one is never made.

Tests enter both: `a_long_input_grows_through_doubled_buffers` in `src/protect/read.rs`, and the request of
5000 bytes in `tests/worker.rs`. The line reader already has a smaller limit in fuzz builds for this reason
(`DROPPED_BYTES` in `src/input/piped.rs`).
