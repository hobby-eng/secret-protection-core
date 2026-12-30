# Checks for AUD-102

The [review](../../../0.5.0.md#aud-102) read an uncommitted state: commit `aef939a` with the fixes after AUD-101 and AUD-101-R1. These are its scripts. They use made-up texts alone and need Linux, Bash and the toolchain of the workspace. Nothing asks for root.

## Run

From the root of the repository, with `WORK` a new folder on a disk with ext4, XFS or F2FS, by its real absolute path. The scripts build there. `CRATE` names a copy of the library to check instead.

```sh
export WORK=/absolute/path/of/a/new/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-102
```

| Command | What it shows |
| --- | --- |
| `bash $D/volumes.sh` | Whether a failed save, and a later cleanup, name a copy that is gone, on tmpfs, on overlay and on NTFS as both drivers of ntfs-3g mount it, each in a user namespace of its own (FUN001). The folder that the variable `FOLDER` names is tried too, as one on a FAT32 volume mounted with `uid=`. Each case prints how many writers ran, and fails where one did not run or a save or a fill ended otherwise than its writer. A volume that gives no later file the number of the copy, as tmpfs, shows nothing of that case, and a line says so. On the state reviewed the script ends with 1 and lists the paths named for good on NTFS, on the repaired one with 0. With 2 a volume could not be made. Needs `mkntfs` and ntfs-3g |
| `bash $D/namespaces.sh` | What the tests of user namespaces leave out here, for a program that AppArmor confines as on Ubuntu 24.04, and for one of this shell (BLD002). They are the tests of the workflow's step "Run the tests that need user namespaces", and `namespaces.py` asks of each by its name that it ran and is a plain `ok`. It ends with 0 where that is so in this shell. The first part shows what the three Linux jobs of CI left out. `python3 $D/namespaces.py --examples` tries only its reading of the results, with one of them left out at a time |
| `bash $D/pauses.sh` | Whether a test fails because the machine stood still (BLD007): the unit tests and the programs `isolation` and `worker`, each frozen for 11 seconds up to nine times, in four rhythms. On the state reviewed it ends with 1 and names one check of `isolation` in each rhythm, on the repaired one with 0. Needs systemd with a session of the user's, cgroup v2 and about four minutes with the build |
| `python3 $D/key.py` | How often a program that runs one short program after another misses a single Ctrl+C (BLD008): Bash, as the test had it on macOS, dash and BusyBox where they are here, and the program that the tests use now, 8000 tries each. It ends with 0 where the last misses none. Bash misses about one in a thousand. Needs Python 3 and about a minute with the build |
| `python3 $D/late_key.py` | Whether a Ctrl+Z that counts as Ctrl+C is lost where the program is told of it 200 ms after its command stopped (FUN007): the check of `isolation` for it, against a copy of the library that waits 50 ms, as before, and against the library as it is. It ends with 0 where that check alone fails on the copy, in its part with the key told late and for the lost key, and is a plain `ok` on the library, with no other check failed. `python3 $D/late_key.py --examples` tries only its reading of the results, on made-up ones. Runs on macOS too. Needs Python 3 and about four minutes with the builds |
| `"$(DEPENDS='libc = "0.2"' bash $D/program.sh key_told)"` | How long after the stop of its command a program is told of the key, and how long a sleep of 20 ms takes (FUN007). It only measures, and ends with 0. On the Macs of CI the key came 0.7 ms after the stop at most, and the sleep took up to 179 ms. Runs on macOS too, and takes about ten seconds |

`gone.rs` is the program that `volumes.sh` runs, and `program.sh` builds it and `key_told.rs`. The scripts are kept as AUD-104 had them corrected: before that `gone.rs` passed over a folder to fill that was refused, whatever the reason, and took any failure with a copy for the writer's, `namespaces.sh` ran a part of the tests and looked for words, and `late_key.py` took a key lost at once for one lost late.

The other findings have tests in the repository, or are about words and workflows. The most of them for FUN001 is `src/files/under_another_name/sequences.rs`, which goes through every short sequence of renames, removals, refusals and cleanups on 20 kinds of volume.
