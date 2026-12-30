# Proofs of small functions, and how texts are put together

Two checks of the audit AUD-106 of `secret-protection-core` 0.5.0. **Both were done in part**: the
short proofs, and the first half of the encodings. What is left is named at the end of each.

- `run.py` and `proofs/`: the proofs and the script that runs them.
- `inputs.md`: every proof, the function it is about, why it is on the list and for which inputs it
  holds; and what was left out.
- `encodings.md`: every text or byte string the library puts together from parts.
- `kernel_texts.py`: a look at how the Linux kernel writes names from outside in three of its texts.

## 1. Proofs (CHECK-BLD-009, in part)

**What.** Some small functions pack several values into one number or a few bytes, which another
process, a signal handler or another thread reads apart again. If one of them loses a bit, a worker
may start with other options than it was given, or a report may claim a protection that is not there.
A test tries some values. Here a tool goes through all of them: [Kani](https://model-checking.github.io/kani/)
turns the function into a formula and works out whether any input within the stated bounds breaks the
claim, overflows a number or panics. `VERIFICATION:- SUCCESSFUL` means that there is none.

**How.** The script copies the crate, puts each file of `proofs/` at the end of the module it is
about and runs Kani on each proof, so the proofs call the library's own functions. Then it plants one
fault for each proof, alone, in the function the proof is about, and requires that the proof fails on
the very claim the fault breaks: a proof that cannot fail shows nothing. In the copy it also lets the
part of `src/os/word.rs` in that Linux builds for the tests alone. It changes nothing in the source.

**Repeat it**, from the root of the repository, on Linux with Kani 0.68.0 (`cargo install --locked
kani-verifier --version 0.68.0`, then `cargo kani setup`) and about 2 GB of free memory:

```bash
python3 docs/audits/harnesses/0.5.0/AUD-106/proofs/run.py . "$(mktemp -d)/work"
```

One proof alone: `ONLY="equal_bytes_is_equality"` before the command. `TIME=600` gives each proof ten
minutes in place of three. The script prints a line for each proof and ends with 1 when one of them
comes out otherwise than it must.

**What came out.** All 12 proofs hold on the source, and each fails on its planted fault, on the claim
that the fault breaks. One run of everything took nine minutes. "Checks" counts what Kani looked at in
one proof: the claims of the proof, and every place in the code it goes through that could overflow,
panic or read past an end.

| Proof | Inputs | On the source | With its fault |
| --- | --- | --- | --- |
| `equal_bytes_is_equality` | two slices of up to 16 bytes | holds, 141 checks, 3 s | fails, as it must, 11 s |
| `a_key_comes_back_from_its_word` | every key of 32 bits | holds, 1 check, 0 s | fails, as it must, 0 s |
| `a_word_comes_back_under_every_key` | every key of 32 bits, every word of 64 | holds, 235 checks, 0 s | fails, as it must, 1 s |
| `strict_work_comes_back_from_its_word` | every value | holds, 268 checks, 0 s | fails, as it must, 0 s |
| `one_node_for_six_halves` | two nodes of three 64-bit numbers | holds, 405 checks, 2 s | fails, as it must, 2 s |
| `a_keystroke_comes_back_from_its_bytes` | every keystroke | holds, 521 checks, 34 s | fails, as it must, 80 s |
| `only_the_bytes_sent_are_taken` | texts of up to 6 bytes | holds, 410 checks, 28 s | fails, as it must, 76 s |
| `options_come_back_from_their_bits` | every value | holds, 112 checks, 0 s | fails, as it must, 0 s |
| `unknown_bits_do_not_come_back` | all 64-bit numbers | holds, 5 checks, 0 s | fails, as it must, 0 s |
| `a_report_is_one_text` | all texts of 26 bytes | holds, 402 checks, 15 s | fails, as it must, 27 s |
| `a_setting_is_one_text` | texts of 3 or 4 characters | holds, 606 checks, 25 s | fails, as it must, 43 s |
| `a_roster_ends_where_its_count_says` | lists of up to two numbers, whole, cut or too long | holds, 1364 checks, 19 s | fails, as it must, 58 s |

**What it cannot show.** A proof holds within its bounds alone (`inputs.md`): longer texts are not
covered. Kani checks its own build of the code, for Linux on x86-64, with no other thread running; it
says nothing about time, about the machine code of a release build or about other systems. In
`word.rs` a small model stands for the system's keys, and their numbers have the type that Linux gives
them, while the library uses that code on Android and Apple's systems.

**Left**: the sizes and guard pages of a reservation, the other packed words of the signal and screen
modules, the decoding of typed characters, the parsers of the system's texts, the masks of the
Linux filter, the terminal filter, the frames of a worker's channel, and the pure functions of the
Windows and Apple modules.

## 2. Encodings (CHECK-FUN-010, first half)

**What.** Where parts are joined into one text, a part that comes from outside may hold the very sign
that parts them: a file's name with a quote in a rule of the sandbox, a program's name with a bracket
in a line of `/proc`. Then one input reads as another. The check lists every such text of the library
with its parts, what keeps them apart and where it is read, and answers for each whether a part from
outside can reach over into the next.

**How.** By reading: every place that builds, splits or parses a text was looked up in `src/`
(`inputs.md` names the searches) and followed from the writer to the reader. The packages were read
from `Cargo.lock`. Four of the texts are also covered by the proofs above. For three texts of the
Linux kernel a small program gives a thread and a file names with a bracket and a line break and looks
how the kernel writes them; with `fault` it reads them as a careless kernel would write them, and must
fail:

```bash
python3 -I docs/audits/harnesses/0.5.0/AUD-106/proofs/kernel_texts.py          # must end with 0
python3 -I docs/audits/harnesses/0.5.0/AUD-106/proofs/kernel_texts.py fault    # must end with 1
```

**What came out.** 30 texts, in `encodings.md`. In none that a program reads can a part from outside
reach over into the next one, and none is read with two texts for one meaning. The error texts of a
save, which a person reads, show a path as it is, with any line break in it. The library hashes no
secret; two names are made with a hash, and one of them, the name of a program's container on Windows,
can be the same for two programs chosen for that, which gains nothing.

**What it cannot show.** Reading can miss a place. What Windows, systemd and Apple's sandbox do with a
text was not tried; `encodings.md` names the rows that rest on them.

**Left**: a table of all conversions between integer types, 747 places by a first count, each with
the reason why it keeps its value on systems of 32 and 64 bits. Those seen on the way cut no value
that comes from outside.
