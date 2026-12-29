# Checks for AUD-100

The [review](../../../0.5.0.md#aud-100) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094 to AUD-099. These are its scripts. They use made-up texts alone and need Linux, Python 3, Bash and the toolchain of the workspace. Nothing asks for root.

Each script ends with 0 where the library does what its texts promise, and with 1 where it does not. On the state reviewed every one of them ends with 1, on the repaired state with 0.

## Run

From the root of the repository, with `WORK` a new folder on a disk with ext4, by its real absolute path. The scripts build there.

```sh
export WORK=/absolute/path/of/a/new/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-100
```

| Command | What it shows |
| --- | --- |
| `bash $D/leftovers.sh` | What saves and cleanups answer of a folder that others use too: beside other threads that save and after the number of a removed file went to another one (FUN001), with the mount of a server that is gone or stands still (FUN002), beside 100,000 entries (FUN003), with the saved file renamed (FUN004) and with the private folder moved (API001). Two NTFS drivers that give a file removed while it is open a name of their own, ntfs-3g and lowntfs-3g, show whether a copy kept so is told until it is closed, by a save and by `fill`, and nothing is told once it is gone. Needs `mkntfs`, both drivers, `fusermount3`, and `unshare` with `newuidmap`, as lowntfs-3g mounts for root alone and gets a user namespace |
| `python3 -B $D/terminal.py` | What a hidden line takes of keys told in kitty's form and of a Linux console's keypad (API003, API004), what a reading does after `kill -STOP` with `bg` and `fg`, or without a terminal of its own (FUN006, FUN007), and what a stopped private screen answers (API002). Takes the path of a copy of the library as its first word |
| `bash $D/namespace.sh` | Whether an ordinary user counts as root in user namespaces, one of them inside another (SEC001). Needs bubblewrap and `unshare` |

`CRATE` names a copy of the library to check instead, for the two shell scripts.

The other findings have tests in the repository, or are about words.
