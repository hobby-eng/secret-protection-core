# What each flagged instruction depends on

Flagged: conditional branches, indirect jumps and calls, divisions, selects and traps, as
`deep-checks machine-code` lists them, and WebAssembly's `select`, which it does not count (its
disassembler prints it as `f32.select`); those were found by search. Numbers are conditional
branches in the order x86-64 / aarch64 / wasm32. "Public" means no secret byte and nothing computed
from one.

## Comparisons (constant time)

| Function | Branches | What sets each condition | Verdict |
| --- | --- | --- | --- |
| `secret_path_equal_bytes` | 3 / 3 / 3 | the two lengths equal or not; the length zero or not; the count of bytes left | public |
| `secret_path_equal_16` | 0 / 0 / 0 | unrolled, no branch | public |
| `secret_path_equal_32` | 0 / 0 / 1 | unrolled on x86-64 and aarch64; on wasm32 a loop to the constant 32 | public |
| `secret_path_equal_secret` | 5 / 5 / 4 | as `equal_bytes`, after two checks of `as_bytes`: the process is the one that made the pages (not on wasm32), the length is within them | public |
| `subtle::black_box::<u8>` | 0 / 0 / 0 | a store and a load of one byte, called for every byte | public |
| `control_leaky_equal`, planted fault | 2 / 2 / 2 | the count of bytes; **whether two secret bytes are equal** | found, as it must be |

No comparison has a division, a select, a table lookup or an address made from a byte. Each byte's
equality becomes 0 or 1 without a branch (`sete`, `cset`, `i32.eq`) and is joined to the answer by
`and`.

## Wipes on drop (nothing left behind)

| Function | Branches | What sets each condition | The wipe in the machine code |
| --- | --- | --- | --- |
| `secret_path_drop_secret`, `secret_path_drop_text` (one code) | 10 / 9 / 19 | the buffer's flags `written`, `counted` and `reading`, whether the pages are locked, the count of forks; on wasm32 also the lengths of the loops and the allocator's own checks | `memset` with 0 over all bytes of the pages; on wasm32 stores of 0, 16 bytes at a time, then byte by byte, before `free` |
| `secret_path_drop_vec` | 9 / 6 / 19 | the count of forks, the number of values, the flag `used`, loop counters | a store of 0 for every value, then the whole room as above |
| `secret_path_drop_keys` | 6 / 6 / 10 | the same | 32 stores of 0 for every key, then the whole room |
| `control_lost_wipe`, planted fault | 1 / 1 / 4 | whether `malloc` gave memory; on wasm32 the allocator's checks | **none: the compiler dropped `fill(0)` before `free`**, as it must be found |

The indirect calls of these functions are calls of `memset` through the table of imported
functions. The traps are on wasm32 alone: the allocator's own checks of a damaged heap.

## Clearing the stack

| Function | Branches | What sets each condition | What the machine code does |
| --- | --- | --- | --- |
| `with_cleared_stack_steps`, key by reference and by value | 14 / 7 / 1 | which registers the processor has, whether the first pass cleared anything | runs the work 2 KiB lower; zeroes every register a call may change, before and after the two passes; stores 0 over the places of the work and of its result |
| `below_cushion`, `run` | 0 / 0 / 0, on wasm32 1 for the length of the copy | the length | the copies of the key lie here, below the 2 KiB, where both passes write |
| `first_pass` | 147 / 153 / 1 | nothing secret is given to it: two constants, its own address and what the system answers about the stack; its 12 / 7 / 0 divisions are by the page size. On x86-64 and aarch64, about 1,000 instructions each, its start, its calls and its divisions were read, not every branch | finds how deep it may go, then calls `clear_steps` for 32 steps |
| `half_a_step_lower`, `clear_steps` | 1 and 2 / 1 and 2 / 3 and 4 | the lowest allowed address, the steps left, loop counters | `memset` with 0 over 2 KiB and 4 KiB of each frame; on wasm32 stores of 0, once before and once after the deeper frames |
| `control_uncleared_stack`, planted fault | 0 / 0 / 1 | the length | **the copy of the key stays in its frame**, as it must be found |

Read by hand for each target: every byte of a frame of the second pass is written, the saved
registers and the return address among them, so that the work's own frames keep nothing.

## The same with cargo's default release profile (x86-64)

A program that sets no profile of its own unwinds and links without LTO, so the library's functions
stay apart. Read by hand there: `equal_bytes`, `Drop for Secret`, `Drop for Typed<u16>` and
`Pages::wipe_any`; the rest by the rules of `check_extracts.py` alone.

| Function | Branches | What sets each condition | What the machine code does |
| --- | --- | --- | --- |
| `equal_bytes` | 3 | the two lengths; the length zero or not; the count of bytes left | as above, one call of `subtle::black_box` for each byte |
| `Drop for Secret` | 10 | the same flags and the count of forks | `memset` with 0 over the pages |
| `Drop for Typed<u16>` | 7 | whether the pages are this process's, the number of values, the flag `used`, loop counters | a store of 0 for every value, then `Pages::wipe_any` |
| `Pages::wipe_any` | 1 | the count of forks | `memset` with 0 over the pages |
