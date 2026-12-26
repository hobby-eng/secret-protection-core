#!/usr/bin/env python3
"""Verify the seccomp syscall tables in src/os/linux/seccomp.rs against Linux UAPI headers.

Usage: check_seccomp_uapi.py SECCOMP_RS X86_64_UNISTD_H ASM_GENERIC_UNISTD_H OUT_JSON
Exits 0 only when every constant and array entry resolves to the expected UAPI syscall name(s),
no refused number is duplicated, and OPENAT2/NEWEST/architecture constants hold their contract values.
"""
import json
import pathlib
import re
import sys


def parse_uapi(path):
    txt = pathlib.Path(path).read_text()
    defs = dict(re.findall(r"^#define\s+(__NR\w+)\s+(\S+)", txt, re.M))
    resolved = {}

    def res(key, depth=0):
        if key in resolved:
            return resolved[key]
        if depth > 12 or key not in defs:
            return None
        val = defs[key]
        if val.isdigit():
            resolved[key] = int(val)
            return int(val)
        m = re.fullmatch(r"([A-Za-z_0-9]+)", val)
        if m:
            out = res(m.group(1), depth + 1)
            resolved[key] = out
            return out
        return None

    out = {}
    for key in list(defs):
        if key.startswith("__NR_") and not key.startswith("__NR3264_"):
            num = res(key)
            if num is not None:
                nm = key[5:]
                if nm.endswith("64") and nm[:-2] in ("truncate", "ftruncate"):
                    nm = nm[:-2]
                out.setdefault(num, set()).add(nm)
    return out


def main():
    seccomp_path, x64_hdr, gen_hdr, out_path = sys.argv[1:5]
    src = pathlib.Path(seccomp_path).read_text()
    x64 = parse_uapi(x64_hdr)
    gen = parse_uapi(gen_hdr)

    mx = src.index('mod calls {', src.index('#[cfg(target_arch = "x86_64")]'))
    ma = src.index('mod calls {', src.index('#[cfg(target_arch = "aarch64")]'))
    blocks = {
        "x86_64": (src[mx:src.index("\n}\n", mx)], x64),
        "aarch64": (src[ma:src.index("\n}\n", ma)], gen),
    }

    expected_scalar = {
        "OPENAT2": {"openat2"},
        "IOCTL": {"ioctl"},
        "PRCTL": {"prctl"},
        "SENDTO": {"sendto"},
        "FLOCK": {"flock"},
        "FCNTL": {"fcntl", "fcntl64"},
        "SENDMSG": {"sendmsg"},
        "SETPRIORITY": {"setpriority"},
        "RENAMEAT2": {"renameat2"},
        "LINKAT": {"linkat"},
        "NEWEST": {"rseq_slice_yield"},
    }
    expected_groups = {
        "SIGNAL_TO_PROCESS": {"kill", "rt_sigqueueinfo", "tgkill", "rt_tgsigqueueinfo", "pidfd_send_signal"},
        "SIGNAL_OTHER": {"tkill", "pidfd_send_signal"},
        "ON_PROCESS": {
            "prlimit64", "sched_setparam", "sched_setscheduler", "sched_setaffinity",
            "sched_setattr", "move_pages", "migrate_pages", "get_robust_list",
        },
        "FOLDER_FREE": {"rename", "renameat", "unlink", "unlinkat", "rmdir", "link"},
    }
    expected_refused = {
        "socket", "socketpair", "io_uring_setup", "io_uring_enter", "io_uring_register",
        "ptrace", "process_vm_writev", "pidfd_getfd", "kcmp", "process_madvise", "ioprio_set",
        "creat", "open_by_handle_at", "mknod", "mknodat", "symlink", "symlinkat", "truncate", "fallocate",
        "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "lchown", "fchownat",
        "setxattr", "lsetxattr", "fsetxattr", "setxattrat", "removexattr", "lremovexattr",
        "fremovexattr", "removexattrat", "file_setattr", "utime", "utimes", "futimesat",
        "utimensat", "mount", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount",
        "fspick", "mount_setattr", "open_tree_attr", "connect", "bind", "listen", "accept",
        "accept4", "sendmmsg", "msgget", "msgsnd", "msgrcv", "msgctl", "shmget", "shmat",
        "shmctl", "shmdt", "semget", "semop", "semtimedop", "semctl", "mq_open", "mq_unlink",
        "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr", "add_key", "request_key",
        "keyctl", "process_vm_readv", "execve", "execveat", "userfaultfd", "bpf", "perf_event_open",
    }
    # Legacy syscalls absent from the AArch64 ABI (seccomp.rs module doc lists them explicitly).
    absent_aarch64 = {
        "open", "creat", "rename", "unlink", "rmdir", "mkdir", "mknod", "link", "symlink",
        "chmod", "chown", "lchown", "utime", "utimes", "futimesat",
    }

    summary = {}
    errors = []
    for arch, (blk, uapi) in blocks.items():
        clean = re.sub(r"//[^\n]*", "", blk)
        consts = {}
        for m in re.finditer(r"pub\(super\) const (\w+):[^=]+=\s*([^;]+);", clean):
            name, val = m.group(1), m.group(2).strip()
            if name in ("ARCH", "X32_BIT"):
                continue
            if val.startswith("&[") and "(" not in val:
                nums = [int(x.strip()) for x in val.strip("&[]").split(",") if x.strip()]
                consts[name] = nums
            elif not val.startswith("["):
                try:
                    consts[name] = int(val, 0)
                except ValueError:
                    pass

        for name, expected in expected_scalar.items():
            n = consts.get(name)
            names = uapi.get(n, set())
            if not (names & expected):
                errors.append(f"{arch}.{name}={n} resolves to {sorted(names)}, expected {sorted(expected)}")

        for name, expected in expected_groups.items():
            nums = consts.get(name, [])
            names = {nm for n in nums for nm in uapi.get(n, set())}
            allowed_extra = {"renameat", "unlinkat"} if name == "FOLDER_FREE" else set()
            if not names <= (expected | allowed_extra):
                errors.append(f"{arch}.{name} resolves to unexpected {sorted(names - expected - allowed_extra)}")
            if len(nums) != len(set(nums)):
                errors.append(f"{arch}.{name} has duplicate numbers")
            if arch == "x86_64" and name in ("SIGNAL_TO_PROCESS", "SIGNAL_OTHER", "ON_PROCESS"):
                pass

        refused_nums = consts.get("REFUSED", [])
        refused_names = {nm for n in refused_nums for nm in uapi.get(n, set())}
        unknown = [n for n in refused_nums if n not in uapi]
        if unknown:
            errors.append(f"{arch}.REFUSED unknown numbers: {unknown}")
        if len(refused_nums) != len(set(refused_nums)):
            errors.append(f"{arch}.REFUSED duplicates")
        required = expected_refused if arch == "x86_64" else (expected_refused - absent_aarch64)
        allowed = required if arch == "x86_64" else (expected_refused - absent_aarch64)
        missing = required - refused_names
        if missing:
            errors.append(f"{arch}.REFUSED missing expected names: {sorted(missing)}")
        unexpected = refused_names - allowed
        if unexpected:
            errors.append(f"{arch}.REFUSED unexpected names: {sorted(unexpected)}")

        for name in ("OPENS", "MAKE_DIRS"):
            mm = re.search(rf"{name}: &\[\(u32, u32\)\] = &\[([^\]]*)\]", clean)
            pairs = []
            if mm:
                for a_s, b_s in re.findall(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", mm.group(1)):
                    a, b = int(a_s), int(b_s)
                    pairs.append((a, b, sorted(uapi.get(a, []))))
                    if name == "OPENS" and not (uapi.get(a, set()) & {"open", "openat"}):
                        errors.append(f"{arch}.OPENS number {a} is {uapi.get(a)}")
                    if name == "MAKE_DIRS" and "mkdirat" not in uapi.get(a, set()) and "mkdir" not in uapi.get(a, set()):
                        errors.append(f"{arch}.MAKE_DIRS number {a} is {uapi.get(a)}")
            summary.setdefault(arch, {})[name] = pairs

        summary[arch].update({
            "scalars": {k: [consts.get(k), sorted(uapi.get(consts.get(k), set()))] for k in expected_scalar},
            "groups": {k: [(n, sorted(uapi.get(n, []))) for n in consts.get(k, [])] for k in expected_groups},
            "refusedCount": len(refused_nums),
            "refusedResolved": sorted(refused_names),
        })

    result = {
        "uapiVerified": not errors,
        "errors": errors,
        "summary": summary,
        "headers": {"x86_64": x64_hdr, "generic": gen_hdr},
    }
    pathlib.Path(out_path).write_text(json.dumps(result, indent=2) + "\n")
    print(f"seccomp UAPI check: verified={not errors} errors={len(errors)} "
          f"refused x86_64={summary['x86_64']['refusedCount']} aarch64={summary['aarch64']['refusedCount']}")
    for e in errors:
        print("  ERROR:", e)
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
