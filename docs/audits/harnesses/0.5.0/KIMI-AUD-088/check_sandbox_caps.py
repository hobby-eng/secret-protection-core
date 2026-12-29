#!/usr/bin/env python3
"""Record namespace, AppArmor, Yama and seccomp capabilities of this host for test limitations.

Usage: check_sandbox_caps.py OUT_JSON
Always exits 0 when the probe itself completes; facts go into OUT_JSON and stdout.
"""
import ctypes
import json
import os
import pathlib
import sys

libc = ctypes.CDLL(None, use_errno=True)


def try_unshare(flag):
    pid = os.fork()
    if pid == 0:
        r = libc.unshare(flag)
        os._exit(0 if r == 0 else (ctypes.get_errno() or 99) % 250)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st)


def try_uid_map():
    pid = os.fork()
    if pid == 0:
        if libc.unshare(0x10000000) != 0:
            os._exit(101)
        try:
            with open("/proc/self/uid_map", "w") as f:
                f.write("0 1000 1\n")
            os._exit(0)
        except OSError as exc:
            os._exit((exc.errno or 1) % 200)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st)


def main():
    out_path = sys.argv[1]
    caps = {
        "unshare_CLONE_FILES_exit": try_unshare(0x00000400),
        "unshare_CLONE_NEWUSER_exit": try_unshare(0x10000000),
        "unshare_CLONE_NEWNS_exit": try_unshare(0x00020000),
        "unshare_CLONE_NEWPID_exit": try_unshare(0x20000000),
        "unshare_NEWUSER_NEWNET_NEWIPC_exit": try_unshare(0x10000000 | 0x40000000 | 0x08000000),
        "unshare_NEWUSER_NEWPID_exit": try_unshare(0x10000000 | 0x20000000),
        "uid_map_write_exit": try_uid_map(),
        "uid_map_text": pathlib.Path("/proc/self/uid_map").read_text(),
        "apparmor_restrict_unprivileged_userns": pathlib.Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text().strip()
        if pathlib.Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").exists() else None,
        "yama_ptrace_scope": pathlib.Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
        if pathlib.Path("/proc/sys/kernel/yama/ptrace_scope").exists() else None,
        "proc_self_status": {
            k: v.strip() for k, v in (line.split(":", 1) for line in pathlib.Path("/proc/self/status").read_text().splitlines() if ":" in line)
            if k in ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp", "Seccomp_filters")
        },
    }
    pathlib.Path(out_path).write_text(json.dumps(caps, indent=2) + "\n")
    print(json.dumps(caps, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
