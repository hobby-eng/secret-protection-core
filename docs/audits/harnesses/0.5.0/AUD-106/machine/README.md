# What the compiler makes of the comparison, the wipes and the stack clearing

Three deep checks of the audit AUD-106 of `secret-protection-core` 0.5.0. The source says that
secrets are wiped and compared in constant time; a compiler may undo both without changing what a
program computes. So these checks look at the compiled code and run it.

| Check | The question |
| --- | --- |
| CHECK-SEC-011 | Does the wipe survive the optimizer, and does compiled code leave copies of a secret where nothing wipes them? |
| CHECK-SEC-012 | Does any branch, division, select or address in the compiled code depend on a secret byte where the library promises that time does not? |
| CHECK-SEC-013 | Can the clock, or Memcheck, tell equal secrets from different ones? |

All three were done **in part**: for the comparisons, the wipes on drop of `Secret`, `SecretText`
and `SecretVec`, and `with_cleared_stack`, on three targets. The other paths are listed in
`inputs.md` as not read yet.

## Repeat it

Needed: Linux on x86-64, the Rust release of `rust-toolchain.toml` with its targets
`aarch64-unknown-linux-gnu` and `wasm32-unknown-unknown` and the component `llvm-tools`, Python 3,
Valgrind (3.26.0 here), and `deep-checks`, the tool of the audit guide that lists the branches of a
compiled function. From the repository's root, with any folder outside it as `OUT`:

```sh
docs/audits/harnesses/0.5.0/AUD-106/machine/run.sh OUT DEEP_CHECKS VALGRIND 3
```

The last number is the processor the timing runs on: choose one of the fast cores, on a machine
that does nothing else. The run takes about three minutes and ends with 0 only if every step did
what it should.

| File | What it does |
| --- | --- |
| `consumer/` | A small program built on the library, with one function for each path, and planted faults named `control_` |
| `build.sh` | Builds the consumer's archive for each target and extracts the machine code of every path |
| `check_extracts.py` | Three rules over the extracts: no branch on a byte in a comparison, a fill with zeros in every drop, both passes and the register clearing in `with_cleared_stack`. Each planted fault must break its rule |
| `memcheck.sh` | Runs the comparisons under Valgrind with every byte marked secret, the leaky comparison first |
| `consumer/src/bin/time_compare.rs` | A million measurements a case: do equal values take as long as different ones? The leaky comparison first |
| `inputs.md` | Every path of a secret, where it lies, why it is on the list, read or not |
| `table.md` | Every flagged instruction that was read, and what it depends on |

## CHECK-SEC-011: is the wipe still there, and is nothing left behind?

A compiler may drop a write that nothing reads again, and a wipe is exactly that. The planted fault
shows it: `control_lost_wipe` fills a key with zeros before it frees it, and the compiled function
holds no such write on any of the three targets. The drops of `Secret`, `SecretText` and
`SecretVec` keep theirs: a call of `memset` over all the bytes of the pages, and for `SecretVec` a
store of zero for every value before it; on WebAssembly, stores of zero over the whole allocation.

`with_cleared_stack` runs a computation 2 KiB below the caller's frame and then overwrites that part
of the stack twice. Read on each target: the copies the computation makes lie below the 2 KiB; the
second pass writes every byte of its frames, which also lie over those of the first; the registers a
call may change are zeroed before and after (WebAssembly has none a program could clear); the places
that held the work and its result are overwritten. A key captured by value was
read from the caller's own copy, with no second one in between, as the guide promises.

## CHECK-SEC-012: does the compiled comparison branch on a secret?

No branch of `equal_bytes` depends on a byte. What decides is the lengths, the count of bytes left
and, for a `Secret`, whether the process is the one that made it. Each byte's equality is turned
into 0 or 1 without a branch and joined by `and`. There is no division, no select, no table.
`table.md` holds every flagged instruction. The planted fault, a loop that stops at the first
difference, is found on every target.

## CHECK-SEC-013: can it be measured?

**Memcheck.** The bytes of a secret are marked as if they had never been set, and Memcheck reports
every branch and address that depends on one. The comparison that stops at the first difference was
reported, as it must be (exit 99). The library's comparisons ran 96 times over marked bytes: 11
lengths from 0 to 1,000, equal or different in the first, the middle or the last byte, as slices,
as arrays of 16 and 32 bytes and as the contents of a `Secret`. There was no report.

**The clock.** Two runs of a million measurements for each case, classes mixed at random, on one
processor of an Intel Core i7-1260P with Linux 7.0. The number is |t|, how far apart the mean times
of equal and of different values lie, measured by their spread; above 4.5 the two can be told apart.

| Length | The other value differs in | Run 1 | Run 2 |
| --- | --- | --- | --- |
| 16 | the first byte | 2.18 | 1.52 |
| 16 | the last byte | 1.84 | 1.58 |
| 16 | every byte | 1.48 | 1.27 |
| 32 | the first byte | 2.47 | 3.03 |
| 32 | the last byte | 2.06 | 0.76 |
| 32 | every byte | 1.34 | 2.51 |
| 64 | the first byte | 1.22 | 2.04 |
| 64 | the last byte | 1.90 | 1.35 |
| 64 | every byte | 1.71 | 3.34 |
| 1024 | the first byte | 2.83 | 1.55 |
| 1024 | the last byte | 2.42 | 1.47 |
| 1024 | every byte | 1.66 | 2.28 |

None is above 4.5. The comparison that stops early gives 4,716 and 6,642 at 32 bytes, and two classes made
alike 1.81 and 3.50: the setup finds a difference where there is one and none where there is none. The
largest value of the library, 3.34, is of the size that two equal classes give by chance. Other
jobs ran on the machine at the same time (load 14.24 before and 19.14 after; 5.27 before and 4.67 after), which hides small
differences: the audit guide asks for an idle machine, so this part is to be repeated on one.

## What this cannot show

- Only the listed paths, on three targets, with this compiler and the library's release profile
  were read; the default profile of cargo only by the script. Another compiler version may make
  other code.
- Reading shows what the code does, not how long an instruction takes on every processor.
- A timing test that finds nothing shows only that this machine, compiler and load gave no
  difference. A fault that needs a rare value may stay unseen.
- Memcheck sees branches and addresses that depend on a marked byte, not instructions whose own
  time varies, and only on the paths that ran.
- Copies the guide says are the caller's, in its own frames, its input strings and registers, were
  not looked for.
