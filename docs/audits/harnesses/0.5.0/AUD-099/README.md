# Checks for AUD-099

The [review](../../../0.5.0.md#aud-099) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094 to AUD-098. These are its scripts. They use made-up texts alone and need Linux, Python 3, Bash and the toolchain of the workspace. Nothing asks for root.

Each script ends with 0 where the library does what its texts promise, and with 1 where it does not. On the state reviewed every one of them ends with 1, on the repaired state with 0.

## Run

From the root of the repository, with `WORK` a new folder on a disk, by its real absolute path. The scripts build there.

```sh
export WORK=/absolute/path/of/a/new/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-099
```

| Command | What it shows |
| --- | --- |
| `bash $D/saving.sh` | What stays after a save, a failed `fill` and a cleanup, and whether the answer tells it: with the file still open on NTFS through ntfs-3g (API001), with one or two descriptors free (FUN002), after 100 leftovers (FUN004) and with a file that its writer renamed (FUN007). Needs `mkntfs` and ntfs-3g. `CRATE` names a copy of the library to check instead |
| `python3 -B $D/jobs.py` | One Ctrl+Z as a worker or a command starts, and a command that the terminal stops again and again (FUN001, FUN003, FUN005). Takes two minutes, longer where programs hang |
| `python3 -B $D/typed.py` | What a hidden line takes of keys sent as sequences, and what the terminal shows after `kill -STOP` and `fg` (API002, SEC001) |
| `python3 -B $D/guide.py` | Whether the check of docs/API.md takes a name that no reader sees or passes over a type (BLD001), and what CI's search finds (BLD002) |

`jobs.py` and `typed.py` take the path of a copy of the library as their first word, and `guide.py` that of a copy of the repository.

`jobs.py` shows a hang now and then where a command starts, in every state and without any handling of signals too: the system holds a program that starts another one until that one runs. The library cannot prevent it, its guide says so, and the script does not count it.

The other findings have tests in the repository, or are about words.
