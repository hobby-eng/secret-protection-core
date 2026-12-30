# Where a program that uses the whole library on Linux can panic or end

What `points.py` lists for the program `whole-api` (x86-64, the library's release profile, Rust
1.100.1), sorted by what reaches each place. "Outside" means a person at the keyboard, a file, the
environment, another process, the network or an answer of the kernel. A `std:` path is code of the
standard library that the compiler inlined into a function of this library; `src/lookups.rs` is
`unicode-normalization`'s and `src/unix/linux_like/mod.rs` is `libc`'s.

## Ends that the guides state

| Place | What | Who reaches it | Verdict |
| --- | --- | --- | --- |
| `std::process::abort` in `ClosedSecret` (`src/protect/closed.rs:302`) | the system refuses to open the pages of a closed secret again | the kernel's refusal | stated: API.md, "A refused opening that a use needs ends the process" |
| `std::process::abort` in `forks::foreign` (`src/os/unix/forks.rs:86`) | a child of `fork` reads a buffer that its parent made | a caller that forks | stated: API.md, "aborts on fresh access to its bytes" |
| `std::process::abort` in `StackThread::end`, `run_on_stack` (`src/os/unix/stack.rs:139`) | a thread on a protected stack cannot be joined | only a thread that ends its own handle: the system refuses no other join | stated: TECHNICAL.md, "A failed join aborts" |
| every `handle_alloc_error`, `raw_vec::handle_error` and `capacity_overflow`, which are handed no place | the heap refuses memory, or a size goes past the address space | a full heap | Rust's own end of a program. Where the guides promise an error instead, `refused` tries each allocation ([allocations.md](allocations.md)) |

## Places that data from outside comes near

| Place | What | What comes from outside, and what keeps it away | Verdict |
| --- | --- | --- | --- |
| `src/terminal_filter.rs:130`, `src/terminal_filter.rs:138`, `src/terminal_filter.rs:264`, `src/terminal_filter.rs:287` | index and cuts in the filter's arrays | each byte a worker writes. The buffer is emptied when it is full; a character's bytes stop at the length its first byte names, 4 at most; a sequence's at `LONGEST`, after which the state `Overlong` keeps nothing | not reached |
| `src/worker.rs:802` | the request buffer cut to the length that the parent sent | four bytes of the parent. Above `most` or the frame's limit the loop ends; above the buffer's capacity a larger one is made first, and a buffer made by `zeroed` is as long as its capacity | not reached |
| `std:alloc/src/io/read.rs:1042`, `std:core/src/io/write.rs:220` | the rest of a buffer after a read or a write | the count the kernel answers for a pipe or a socket, which is never above what was asked | not reached |
| `src/os/unix.rs:871` | the rest of a text after `write` | the same; a count of 0 is an error of the call | not reached |
| `src/protect/read.rs:71`, `src/protect/read.rs:81` | room for the next piece of an input | the reader's count, which is the caller's own code: one above the room given is refused as `InvalidData` | not reached |
| `src/os/linux.rs:1037`, `src/os/linux.rs:1056` | what was read of `/proc/self/status` and `/proc/self/maps` | the files' length, however long: `read_some` counts no more than the room it was given | not reached |
| `src/nfkd.rs:85`, `src/nfkd.rs:92`, `src/nfkd.rs:100`, `src/nfkd.rs:123`, `src/nfkd.rs:124`, `src/nfkd.rs:126`, `src/nfkd.rs:140` | cuts of the normalized text, and the second buffer for ordering | any text a person types. The counting pass and the writing pass take the same steps over the same text, so the room and the second buffer are there when they are needed | not reached; the library's tests put every code point, random texts and long runs through it |
| `src/lookups.rs:54`, `src/lookups.rs:66` | tables of `unicode-normalization` | any character. The offsets are the table's own | not reached; the test over every code point tries each |
| `src/os/unix/terminal.rs:162` | which copy of a standard stream takes the prompt | the streams as the program finds them. The index is one of 0, 1 and 2 | not reached |
| `src/unix/linux_like/mod.rs:1823` | `FD_SET` | the terminal's descriptor number. One at or above `FD_SETSIZE` is refused before, as an error | not reached |
| `std:std/src/sys/process/mod.rs:63`, `std:std/src/sys/process/mod.rs:67`, `std:std/src/sys/process/mod.rs:71` | `Command::output` unwraps a failed read of what `systemd-run` answers, in `restart_without_swap` | only a read of a pipe that fails: no memory for the answer, two bytes and a newline in the good case. The other two lines read streams that this call does not take | a panic where any other allocation would end the program; not worth a repair |
| `std:std/src/sys/thread/unix.rs:617` | `thread::sleep` where the kernel answers something else than an interruption | a filter that another program put on this one and that refuses `clock_nanosleep`; the library's own does not | the standard library's own assumption |

## Places that only a broken invariant or a caller's misuse reaches

| Place | What keeps it away |
| --- | --- |
| `src/protect.rs:217`, `src/protect.rs:227`, `src/protect.rs:235`, `src/protect.rs:309` | the length of a buffer is never above its capacity: `push` checks the sum, with overflow, before it writes, and `truncate` only shortens |
| `src/os/linux/stack.rs:61`, `src/os/linux/stack.rs:301`, `src/os/linux/stack.rs:403`, `std:core/src/num/mod.rs:1457`, `std:core/src/iter/adapters/step_by.rs:36` | the page size as a divisor or a step: `sysconf` gives it from the kernel's own value, never 0, and a failure counts as 4096 |
| `src/os/linux/awake.rs:101`, `src/os/linux/awake.rs:147`, `src/os/unix/screen.rs:1063`, `src/screen.rs:453`, `src/screen.rs:568`, `src/screen.rs:572` | an instant plus a constant of at most some seconds. Where a caller gives the time (`call_within`, `start_within`, `key_within`, `set_end_grace`, `raise_fork_patience`) the sum is checked: `Duration::MAX` means no end |
| `std:core/src/time.rs:281` | the clock's seconds and nanoseconds as a `Duration`: the kernel gives fewer than a second of nanoseconds |
| `src/os/unix/child.rs:95`, `src/os/unix/signals.rs:970` | a descriptor of -1 after a call that said it made one |
| `src/os/files/mark.rs:563`, `src/os/files/mark.rs:620`, `std:alloc/src/collections/btree/navigate.rs:164`, `std:alloc/src/collections/btree/navigate.rs:204`, `std:alloc/src/collections/btree/navigate.rs:552`, `std:alloc/src/collections/btree/navigate.rs:621`, `std:alloc/src/collections/btree/node.rs:1280`, `std:alloc/src/collections/btree/node.rs:1349`, `std:alloc/src/collections/btree/node.rs:1598`, `std:alloc/src/collections/btree/node.rs:1946`, `std:alloc/src/collections/btree/node.rs:240`, `std:alloc/src/collections/btree/node.rs:373`, `std:alloc/src/collections/btree/node.rs:713`, `std:alloc/src/collections/btree/node.rs:717`, `std:core/src/slice/sort/stable/quicksort.rs:71`, `std:core/src/slice/sort/stable/quicksort.rs:77` and the check of an order beside it | places in a list made as long as the marks sought, and the standard library's own map and sort over numbers |
| `src/os/unix/worker.rs:437`, `std:std/src/sys/thread/unix.rs:136`, `std:std/src/thread/lifecycle.rs:230`, `std:std/src/thread/lifecycle.rs:234` | a scoped thread that starts a worker: it is joined and its panic would be an error of the call; the rest is the standard library's own state |
| `std:alloc/src/vec/mod.rs:4111`, `std:alloc/src/vec/spec_from_iter_nested.rs:57` | a list of the environment longer than the address space |
| `std:std/src/panicking.rs:181` | the hook for a build that aborts on a panic is put in by the first hidden reading or private screen: only a program that starts one inside its own panic hook meets the refusal |
| `std:std/src/thread/local.rs:429` | a thread's own word after its thread cleaned up: these words need no cleaning, so the standard library always gives them |
| `std:std/src/io/stdio.rs:893`, `std:std/src/io/stdio.rs:1133`, `std:std/src/sync/reentrant_lock.rs:288` | a write to standard output or error from inside another one on the same thread: no code of a caller runs there |
| `std:std/src/sync/mpmc/array.rs:353`, `std:std/src/sync/mpmc/array.rs:355`, `std:std/src/sync/mpmc/array.rs:405`, `std:std/src/sync/mpmc/array.rs:407`, `std:std/src/sync/mpmc/context.rs:48`, `std:std/src/sync/mpmc/list.rs:243`, `std:std/src/sync/mpmc/mod.rs:409`, `std:std/src/sync/mpmc/waker.rs:188`, `std:std/src/sync/mpmc/zero.rs:126`, `std:std/src/sync/mpmc/zero.rs:134`, `std:std/src/sync/mpmc/zero.rs:168`, `std:std/src/sync/mpmc/zero.rs:175`, `std:std/src/sync/mpmc/zero.rs:197`, `std:std/src/sync/mpmc/zero.rs:199`, `std:std/src/sync/mpmc/zero.rs:200`, `std:std/src/sync/mpmc/zero.rs:204`, `std:std/src/sync/mpmc/zero.rs:205`, `std:std/src/sync/mpmc/zero.rs:237`, `std:std/src/sync/mpmc/zero.rs:265`, `std:std/src/sync/mpmc/zero.rs:267`, `std:std/src/sync/mpmc/zero.rs:271`, `std:std/src/sync/mpmc/zero.rs:277`, `std:std/src/sync/mpmc/zero.rs:287`, `std:std/src/sync/once.rs:167`, `std:std/src/sync/once.rs:227`, `std:std/src/sync/once_lock.rs:309` | the standard library's own state of a channel, a `Once` and a `OnceLock` |

The 22 trap instructions that follow no call all stand behind the counter of an `Arc`, which ends a
program after 2^63 clones; the others follow a call that never returns.

`src/whole_api.rs:176` and `src/whole_api.rs:177` are the check's own control: two panics planted in
`a_planted_panic` of the program, which the list has to hold. `std:core/src/io/write.rs:411` and
`std:std/src/io/stdio.rs:1209` are the `println!` of the program's own `main`, which panics where
its standard output is closed; the library prints nothing that way.
