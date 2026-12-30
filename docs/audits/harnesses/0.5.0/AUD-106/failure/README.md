# What happens when something fails: panics, and memory that runs out

Two questions about the library, asked for the audit AUD-106 of version 0.5.0 on Linux on x86-64:

1. Can anything that comes from outside (typed text, a file, another process, an odd setting of the
   system) make a program that uses the library panic or end? And does a panic, an error or a
   `{:?}` ever print a secret?
2. When the system has no memory left in the middle of a call, is the secret still wiped, is the
   answer the one that the guide promises, and is a file that was being saved whole or not there?

A third question, how much stack the library needs (CHECK-API-007), was not asked here yet.

## Run it

From the repository's root, with the toolchain of `rust-toolchain.toml` and the crates of
`Cargo.lock` available offline, Bash, Python 3, `objdump` and `readelf`. The folder is new or empty,
lies outside the repository and takes everything that is built; put it on a disk rather than in
memory, as the saves are tried in it. It takes about two minutes and less than 1.2 GB of memory.

```bash
export CARGO_NET_OFFLINE=true
bash docs/audits/harnesses/0.5.0/AUD-106/failure/run.sh ../failure-checks
```

It ends with "every check passed" and 0, or with "a check failed" and 1. With `DEEP_CHECKS=` and the
path of the workspace's program `deep-checks` it also writes the lists of functions that can panic.
One operation alone: `refused FOLDER once NAME`, with the names of `src/refused.rs`.

## What was checked, and what came out

| Check | How | Result |
| --- | --- | --- |
| Where the library can panic or end (CHECK-API-006) | `whole_api.rs` calls every public item for Linux, so that the linker keeps all of the library. `points.py` reads the finished program and names the source line of each call that panics or ends. [panics.md](panics.md) says for each line what can reach it, and the script fails where a line is missing there. | 380 calls at 94 places in the library, and 119 at 27 where its code was built into the program or lies in the program itself; all are traced. None can be reached by what comes from outside. The rest are ends that the guide states, a refused allocation, or a state that the code itself rules out. |
| Whether a secret is printed (CHECK-API-006) | `prints.rs` puts a marked secret in each public type, prints it in every form, makes panics beside a secret, and searches what was printed for the mark as text, as numbers and as hexadecimal digits. | 105 pieces printed, none shows the mark |
| What a refused allocation does (CHECK-API-008) | `refused.rs` runs 38 operations in processes of their own, once for each request for memory, with that one refused, then with all later ones refused too. It searches the memory for the secret afterwards and looks into the folder of a save. | 1,052 processes, no promise broken: [allocations.md](allocations.md) |

Each check also has to catch faults that were planted on purpose: two panics in `whole_api.rs`, six
texts that do show the mark, and eight operations that lose a secret, an old file or their answer.
All were caught.

## What it cannot show

- Only Linux on x86-64 was read and run. The code for Windows, macOS and WebAssembly is not covered.
- The list of panics holds the calls in the library's own code. A panic inside a function of the
  standard library that is called and not built in is seen only by reading the source, which was
  done for the calls that take values from outside.
- The operations are the constructors and growing calls of the buffers, each call that saves, with
  each of the three `SaveOptions` for a file, and a worker's start, call and end. Reading a line, commands, the private screen, hidden input,
  isolation and strict work are not among them, nor are the allocations inside the worker's process.
- Memory that the C library or the kernel takes for itself was never refused.
- A process that ended by itself cannot be searched for the secret: it is gone, with its memory.
- `Debug` of the types that need a terminal was read in the source, not run: it writes a fixed name.
