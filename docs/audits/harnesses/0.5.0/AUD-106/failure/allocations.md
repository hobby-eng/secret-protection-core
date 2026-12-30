# What each operation does when it is refused memory

The table that CHECK-API-008 asks for, on Linux on x86-64. `refused` ran each operation in a
process of its own: once to count its requests for memory, then once for each request with that
one refused ("one refused"), then again with that one and every later one refused ("all from there
on"). A request is an allocation on the heap or a call of `mmap`, `mremap`, `mprotect` or `mlock`,
by which the pages of a secret come and are opened and closed. 1,052 processes in all.

"Fine" means that the operation did its work: the content was right, a buffer from a `locked`
constructor said that it is locked. "Ends" is Rust's own end where the heap is full, by SIGABRT.
After each run that did not end the process, its writable memory was searched for the marked secret, and
none of it was left.

## Buffers

| Operations | Requests | One refused | All from there on refused | Promised (`docs/API.md`) |
| --- | --- | --- | --- | --- |
| `Secret::with_capacity`, `locked`, `zeroed`; `SecretVec::with_capacity`, `locked`; `SecretText::with_capacity`, `locked`, `copy_of`; `SecretLine::with_capacity` with a line typed | 3 or 4 | fine: other pages are taken | ends, or fine where only the list of pages kept for reuse got no room | an allocation that fails ends the process |
| `Secret::try_with_capacity`, `try_zeroed`, two at once, a push past the end; `SecretVec::try_with_capacity`; `SecretText::try_with_capacity`, a push past the end | 3 to 7 | fine | `NoMemory`, or fine as above | `NoMemory` |
| `Secret::read_from`, `read_exact_from` | 4 | fine | an I/O error of the kind `OutOfMemory`, or fine as above | `OutOfMemory`, what was read wiped |
| `SecretVec::from_vec` | 5 | fine; ends where the vector itself, made by the caller, gets no room | ends, or fine as above | ends the process |
| `ClosedSecret::with_capacity`, `locked`, `preferring_lock` | 9 | fine, or ends where the pages cannot be opened for a use | the same, and ends where there are no pages | ends the process in both cases |
| `ClosedSecret::try_with_capacity`, `try_preferring_lock` | 13, 9 | fine, or ends where the pages cannot be opened for a use or for the wiping | the same, and `NoMemory` where there are no pages | `NoMemory` from the constructor; a refused opening ends the process |
| `WorkArea::new` | 3 | `None`; fine where only the lock is refused | the same | `None` |
| `WorkArea::locked` | 3 | `NoMemory`; `NotLocked` where the lock is refused | the same | `NoMemory`, `NotLocked` |
| `Nfkd::write` | 5 | fine | `NoMemory`, or fine as above | `NoMemory` |

## Saves

Every refused request ended the process: all of them are small allocations on the heap, and the
guide promises no error for them. What counts is the folder afterwards, the same in both passes.

| Operation | Requests | At the name | Beside it: runs with something left, of these with written bytes |
| --- | --- | --- | --- |
| `publish_new_file` | 33 | 29 × nothing, 4 × the whole file | 21, 6 |
| the same onto a name that is taken | 3 | the old file, untouched | 0 |
| the same with a writer that fails | 33 | nothing | 21, 4 |
| `SaveOptions::allow_open_volume` | 36 | 32 × nothing, 4 × the whole file | 21, 6 |
| `SaveOptions::reserve_name` | 33 | 29 × nothing, 4 × the whole file | 21, 6 |
| `SaveOptions::stage_beside` | 26 | 22 × nothing, 4 × the whole file | 15, 6 |
| `publish_new_folder` with two files | 52 | 48 × nothing, 4 × the whole folder | 40, 11 |
| `reserve_file` and `fill` | 12 | 9 × nothing, 3 × the reserved file, empty | 0 |
| `try_folder` | 43 | (gives no name) | 28, 0 |
| `make_folders` for two folders | 28 | 10 × nothing, 12 × the first one, empty, 6 × both | 0 |

So no name ever held a part of a file, and no old file was touched. What is left beside the name is
the save's private folder, `.staging-` and 16 digits, mode 0700, with the file in it, mode 0600, or
with `stage_beside` the file itself. The process that could have removed it is gone.

## A worker's start, a call and its end

29 requests, counted in the parent alone. One refused: 23 × ends, 4 × fine; once the start answers
`PermissionDenied`, with the words for a system on which any process could attach to a worker: the
buffer for Yama's setting got no room, and a setting that cannot be read counts as a bad one; and
once the thread that waits for the worker ends the process, as the standard library does where the
stack of a thread's signal handler gets no guard page. All refused: ends, but once.

## Controls

Each breaks one rule on purpose, and each was caught: a secret in a plain vector is found in memory;
an operation that ends the process where an error is promised; one that panics (in the first pass
only: a panic needs memory itself); one that never returns; one that gives another error than promised;
a save that writes at the name itself; one that removes the old file first; one that leaves a copy
that nothing names.
