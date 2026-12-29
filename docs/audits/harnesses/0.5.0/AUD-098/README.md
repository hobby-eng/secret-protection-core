# Checks for AUD-098

The [review](../../../0.5.0.md#aud-098) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094 to AUD-096 and the repair after AUD-097. These are its scripts. They use made-up texts alone and need Linux, Python 3, Bash and the toolchain of the workspace. Nothing asks for root.

Each script ends with 0 where the library does what its texts promise, and with another code where it does not. On the state reviewed most of them end so, as the table says, because they show a finding. On the repaired state they end with 0, but for two: `search.py` puts its modules into the code as it was reviewed and does not fit the repaired code, and `unrun-check.sh` runs the commands that CI had then, so it ends with 0 in every state.

Two scripts were fitted to the repaired library after the audit, and still tell the two states apart. The stand-in in `flush.c` no longer waits for a folder that is opened only after a removal, as the library now opens it before. `flush.sh` tries again where chance does not bring the order that it needs, which it met later in about one run of ten. `windows_cleanup.rs` asks that a folder of someone else's is told alike for each kind of name.

## Run

From the root of the repository, with `WORK` a new folder on a disk, by its real absolute path. The scripts build there.

```sh
export WORK=/absolute/path/of/a/new/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-098
```

| Command | What it shows | State reviewed |
| --- | --- | --- |
| `bash $D/cleanup.sh` | What `remove_left` says and what stays, on the disk and on an NTFS image through ntfs-3g, with a handle still open, and with two calls at once (API002, API003). Needs `mkntfs` and ntfs-3g | 1 |
| `python3 -B $D/search.py` | Every state that a cleanup can get into, against a model of the drive, and the same with 13 faults put into the library (API002, BLD001) | 1 |
| `bash $D/windows-cleanup.sh` | The Windows side of API001 and API002 under Wine | 101 |
| `bash $D/refused-name.sh` | A save under a name that the file system refuses, on tmpfs with strict names and on NTFS (API001) | 1 |
| `bash $D/flush.sh` | Two saves that fail together while a stand-in for `fsync` refuses one flush (FUN007). Needs a C compiler | 1 |
| `python3 -B $D/stops.py` | Ctrl+Z and a read in the background while a command runs, 20 times in each mode (FUN004, FUN005) | 1 |
| `bash $D/terminal.sh` | What the terminal and, under Wine, the console are left with (FUN001 to FUN003) | 1 |
| `python3 -B $D/rooms.py` | `available_memory` in a scope with `MemoryHigh` and after `lock_all_memory` (FUN006). Needs the user's systemd | 1 |
| `bash $D/unrun-check.sh` | A fault in `src/nfkd.rs` that the commands of CI do not see (BLD002) | 0 |
| `python3 -B $D/lines.py` | Files over 800 lines of code without a written reason (ARC001) | 1 |
| `bash $D/miri.sh` | Miri on x86-64, i686 and s390x and with tree borrows. Needs the nightly named in it | 0, two parts by themselves |
| `bash $D/fuzz.sh` | Every fuzz target for 30 seconds. Needs cargo-fuzz | 0 |

`unrun-check.sh` shows what the commands of CI at the time left unseen; CI has run every test with every feature since. `terminal.sh` leaves the console out and says so where Zig, cargo-zigbuild or Wine is missing.

## The search

`search.py` copies the library, puts `staged_states.rs` or `empty_states.rs` into it as a test module and runs it. A state is what the drive holds, what the newest mount shows, what a flush has confirmed and what the record remembers. From each state the search takes every step it knows: a name that goes, comes back or cannot be looked at, a flush that is refused, a drive that is gone or is another one. After each call it compares the answer with the model. A copy that is left must be named, now and by the next call, and a record may go only once nothing is left.

The four searches named `within` let a name come back inside a call. The first form of this audit did not have them and found nothing wrong. They find API002 in the library reviewed.

The repaired library carries searches of its own, written anew for its rule: `src/os/files/place/states.rs` for a staged copy and its folder, `src/files/states.rs` for an empty file or folder. They run with the unit tests on Linux.

Set `TMPDIR` to a folder in memory: a search takes seconds there and many minutes on a disk. `AT_ONCE` says how many copies are built at the same time.
