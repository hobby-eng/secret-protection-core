# Checks for AUD-101

The [review](../../../0.5.0.md#aud-101) read an uncommitted state: commit `2f48c6c50296396ffeb0a192b4218f99d51ed486` with the fixes after AUD-094 to AUD-100. These are its scripts. They use made-up texts alone and need Linux, Python 3, Bash and the toolchain of the workspace. Nothing asks for root.

Each script ends with 0 where the library does what its texts promise, and with 1 where it does not. On the state reviewed every one of them ends with 1, on the repaired state with 0.

## Run

From the root of the repository, with `WORK` a new folder on a disk with ext4, XFS or F2FS, by its real absolute path. The scripts build there. `CRATE` names a copy of the library to check instead.

```sh
export WORK=/absolute/path/of/a/new/folder CARGO_NET_OFFLINE=true
D=docs/audits/harnesses/0.5.0/AUD-101
```

| Command | What it shows |
| --- | --- |
| `bash $D/sandbox.sh` | What a hidden line and a private screen do in the background of a real Bash: outside a sandbox, under `script`, in the process namespaces of bubblewrap and `unshare`, and as process 1 of one, each brought back with `fg` or ended with `kill` (FUN004); and whether a reading ends once the shell that could bring it back is gone (FUN005). 21 cases, about half a minute. Needs bubblewrap, `unshare` and `script` |
| `bash $D/nobody.sh` | Whether a user who shows as 65534 in a user namespace, as `nobody` of a container does, counts as root, there and in a namespace inside another one, and whether a second report says the same as the first (SEC001, SEC002). Needs bubblewrap and `unshare` |
| `bash $D/coarse-times.sh` | Whether a failed save, and a failed `fill`, name a copy that is gone where the file system keeps whole seconds (FUN006). It cuts the times of files in a copy of the library, as mounting such a file system takes root |

The other findings have tests in the repository, or are about words. FUN001 and the parts of FUN002 on Windows and macOS were found by reading and wait for runs on those systems.
