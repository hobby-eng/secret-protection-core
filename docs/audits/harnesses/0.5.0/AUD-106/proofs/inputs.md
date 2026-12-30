# What was checked, where it lies and why

## Proofs

Each file in `proofs/` is put at the end of the module it is about, in a copy of the crate, so that
it calls the library's own private functions and not a rewriting of them.

| Proof | File | About (source) | Why it is on the list | For which inputs |
| --- | --- | --- | --- | --- |
| `equal_bytes_is_equality` | `compare.rs` | `equal_bytes` (`src/compare.rs`) | programs compare codes and tags of secrets with it; a wrong yes lets one in | any two slices of 0 to 16 bytes |
| `a_key_comes_back_from_its_word` | `word.rs` | `known` (`src/os/word.rs`) | the word of a thread on Android, Apple's systems and Windows with the GNU tools lies under a key of the system's, and Android's key numbers are negative: a bit lost would read another's word | every key number of 32 bits, as Linux types it; Android's type is signed and Apple's has 64 bits, and neither is built here |
| `a_word_comes_back_under_every_key` | `word.rs` | `KeyWord` (the same file) | the key is kept as its number plus one, 0 for none | every key number of 32 bits, every word of 64 bits, set twice; a model stands for the three functions that call the system |
| `strict_work_comes_back_from_its_word` | `strict.rs` | `Now::set`, `Now::get` (`src/protect/strict.rs`) | two values packed into one word decide which guarantees a buffer must have | every value |
| `one_node_for_six_halves` | `terminal.rs` | `NodeCells` (`src/os/unix/terminal.rs`) | tells one terminal from another in a signal handler | any two nodes of three 64-bit numbers |
| `a_keystroke_comes_back_from_its_bytes` | `input.rs` | `Keystroke::to_bytes`, `from_bytes` (`src/input.rs`) | a key of a secret on its way to the worker | every key, all 1,112,064 characters included |
| `only_the_bytes_sent_are_taken` | `input.rs` | the same | no second text for one key | every text of 0 to 6 bytes |
| `options_come_back_from_their_bits` | `options.rs` | `Options::to_bits`, `from_bits` (`src/protect/options.rs`) | the options a worker is started with | every value |
| `unknown_bits_do_not_come_back` | `options.rs` | the same | by this a worker refuses a setting it does not know | all 2^64 numbers |
| `a_report_is_one_text` | `worker.rs` | `understood` (`src/worker.rs`), `Isolation::to_bytes`, `from_bytes` (`src/protect.rs`) | the parent believes this report about the worker's protection | all 2^208 texts of 26 bytes |
| `a_setting_is_one_text` | `worker.rs` | `setting` (`src/worker.rs`) | whoever starts the program can write this text | every text of 3 or 4 ASCII characters, as Unix reads it |
| `a_roster_ends_where_its_count_says` | `worker.rs` | `read_roster` (`src/worker.rs`) | a count read from a pipe decides how much is read | every list of none, one or two numbers, with a byte more or cut short; three that say more than allowed |

`run.py` holds, for each proof, the fault that is planted to see it fail.

## Left out, and why

- The frames of requests and answers (`requests`, `read_answer` in `src/worker.rs`) put what they
  read into protected pages, which are made by system calls that Kani does not follow. The table of
  encodings covers them by reading.
- The wiping of a sent key: it ends in a line of assembly, which Kani does not follow.
- The system's own calls for a thread's key: Kani follows no foreign function, so a model stands in
  their place (`proofs/word.rs`). Of `make`, only the way it keeps the number is repeated there.
- The time that `equal_bytes` takes: Kani knows no time.
- Settings of 5 characters and more, and lists of more than two numbers: Kani ran out of 1800 MB. For
  the same reason each length is taken by itself, and in `a_setting_is_one_text` a function that fails
  the proof when it is reached stands in the place of the standard library's search in texts of 16
  bytes and more, which none of these texts reaches.

## Encodings

The rows of `encodings.md`. They were found by searching `src/` for every place that builds a text or
bytes (`format!`, `write!`, `concat`, `CString::new`, `to_le_bytes`, `to_ne_bytes`, `encode_utf16`),
starts a program, or splits or parses a text it reads (`split`, `splitn`, `split_once`,
`strip_prefix`, `parse`, `from_str_radix`). With the tests and the error texts of one line left aside
that gave 249 places. Those without a row handle numbers alone, or one whole text, or fixed words of
the system's.
