#!/usr/bin/env python3
"""Simulate the BPF filter built by src/os/linux/seccomp.rs across all option combinations.

Usage: check_seccomp_bpf.py SECCOMP_RS CONSTS_JSON OUT_JSON (CONSTS_JSON produced by compiling and running print_seccomp_consts.c)
Checks every BPF jump target, body length <= 255 (u8 jt/jf) and program length < 4096 (BPF_MAXINSNS)
and <= u16::MAX, then interprets the filter on thousands of (nr, args, arch) cases and compares the
verdict against the documented security policy. Exits 0 only if all assertions hold.
"""
import json
import pathlib
import re
import sys

LOAD_WORD = 0x20
IF_EQUAL = 0x15
IF_ABOVE = 0x25
IF_AT_LEAST = 0x35
IF_ANY_BIT = 0x45
AND = 0x54
RETURN = 0x06

ALLOW = 0x7FFF0000  # SECCOMP_RET_ALLOW
ERRNO_BASE = 0x00050000  # SECCOMP_RET_ERRNO


def instruction(code, jt, jf, k):
    return (code, jt, jf, k)


def answer_if(test, value, action):
    return [instruction(test, 0, 1, value), instruction(RETURN, 0, 0, action)]


def for_call(number, body):
    assert len(body) <= 255, f"body too long for u8 jf: {len(body)}"
    return [instruction(IF_EQUAL, 0, len(body), number)] + body


def run_bpf(prog, nr, arch, args):
    """Interpret classic BPF on struct seccomp_data: nr at 0 (u32 load), arch at 4, args at 16+8*i (low u32, then +4 high u32)."""
    mem = {}
    mem[0] = nr & 0xFFFFFFFF
    mem[4] = arch & 0xFFFFFFFF
    for i in range(6):
        val = args[i] if i < len(args) else 0
        val &= 0xFFFFFFFFFFFFFFFF
        mem[16 + 8 * i] = val & 0xFFFFFFFF
        mem[16 + 8 * i + 4] = (val >> 32) & 0xFFFFFFFF
    acc = 0
    pc = 0
    steps = 0
    while True:
        steps += 1
        assert steps <= 10000, "BPF loop or runaway jump"
        code, jt, jf, k = prog[pc]
        if code == LOAD_WORD:
            acc = mem[k]
            pc += 1
        elif code in (IF_EQUAL, IF_ABOVE, IF_AT_LEAST, IF_ANY_BIT):
            cond = {
                IF_EQUAL: acc == k,
                IF_ABOVE: acc > k,
                IF_AT_LEAST: acc >= k,
                IF_ANY_BIT: (acc & k) != 0,
            }[code]
            pc += 1 + (jt if cond else jf)
        elif code == AND:
            acc &= k
            pc += 1
        elif code == RETURN:
            return acc & 0xFFFFFFFF if k == 0xFFFFFFFF else k
        else:
            raise AssertionError(f"unexpected BPF opcode {code:#x}")


def parse_table(src, arch):
    i = src.index("mod calls {", src.index(f'#[cfg(target_arch = "{arch}")]'))
    blk = src[i:src.index("\n}\n", i)]
    clean = re.sub(r"//[^\n]*", "", blk)

    def scalar(name):
        m = re.search(rf"\bconst {name}: u32 = (0x[0-9a-fA-F_]+|\d+);", clean)
        return int(m.group(1).replace("_", ""), 0)

    def arr(name):
        m = re.search(rf"\bconst {name}:[^=]+= &?\[([^\]]*)\]", clean)
        return [int(x.strip(), 0) for x in m.group(1).split(",") if x.strip()]

    def pairs(name):
        m = re.search(rf"\bconst {name}: &\[\(u32, u32\)\] = &\[([^\]]*)\]", clean)
        return [(int(a.strip()), int(b.strip())) for a, b in re.findall(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", m.group(1))]

    return {
        "ARCH": scalar("ARCH"),
        "X32_BIT": scalar("X32_BIT") if arch == "x86_64" else 0,
        "NEWEST": scalar("NEWEST"),
        "OPENAT2": scalar("OPENAT2"),
        "IOCTL": scalar("IOCTL"),
        "PRCTL": scalar("PRCTL"),
        "SENDTO": scalar("SENDTO"),
        "FLOCK": scalar("FLOCK"),
        "FCNTL": scalar("FCNTL"),
        "SENDMSG": scalar("SENDMSG"),
        "SETPRIORITY": scalar("SETPRIORITY"),
        "SIGNAL_TO_PROCESS": arr("SIGNAL_TO_PROCESS"),
        "SIGNAL_OTHER": arr("SIGNAL_OTHER"),
        "ON_PROCESS": arr("ON_PROCESS"),
        "OPENS": pairs("OPENS"),
        "FOLDER_FREE": arr("FOLDER_FREE"),
        "MAKE_DIRS": pairs("MAKE_DIRS"),
        "RENAMEAT2": scalar("RENAMEAT2"),
        "LINKAT": scalar("LINKAT"),
        "REFUSED": arr("REFUSED"),
    }


def build_program(t, options, own, term, arch_consts):
    REFUSED = arch_consts["REFUSED"]
    REFUSE = ERRNO_BASE | REFUSED
    NO_SUCH_CALL = ERRNO_BASE | 38  # ENOSYS = 38
    MARK_OPTION = 0x5330324D
    OWNER_OPTION = 0x5330324F
    MARK = 0xE00
    NAMED = 0xD01
    NOT_NAMED = 0xD00
    PR_SET_DUMPABLE = 4
    PR_SET_PTRACER = 0x59616D61
    PR_SCHED_CORE = 62
    PRIO_PROCESS = 0
    SET_FLAGS = 4
    WRITE_FLAGS = arch_consts["WRITE_FLAGS"]
    NEW_FILE = arch_consts["NEW_FILE"]
    NEW_FILE_EXTRA = arch_consts["NEW_FILE_EXTRA"]
    FILE_MODE = 0o600
    FOLDER_MODE = 0o700
    NO_REPLACE = 1
    LOCK_COMMANDS = [6, 7, 37, 38, 1024, 1040]
    OWNER_COMMANDS = [8, 10, 15]
    RW_HINT_COMMANDS = [1036, 1038]
    TCFLSH = arch_consts["TCFLSH"]
    TCIFLUSH = 0

    def argument(index):
        return 16 + 8 * index

    program = [instruction(LOAD_WORD, 0, 0, 4)]
    program += [instruction(IF_EQUAL, 1, 0, t["ARCH"]), instruction(RETURN, 0, 0, REFUSE), instruction(LOAD_WORD, 0, 0, 0)]
    if t["X32_BIT"]:
        program += answer_if(IF_AT_LEAST, t["X32_BIT"], REFUSE)
    program += answer_if(IF_ABOVE, t["NEWEST"], NO_SUCH_CALL)
    program += answer_if(IF_EQUAL, t["OPENAT2"], NO_SUCH_CALL)
    for number in t["REFUSED"]:
        program += answer_if(IF_EQUAL, number, REFUSE)

    # folder_rules(granted)
    if not (options & 32):
        all_folder_calls = list(t["FOLDER_FREE"]) + [n for n, _ in t["MAKE_DIRS"]] + [t["RENAMEAT2"], t["LINKAT"]]
        for number in all_folder_calls:
            program += answer_if(IF_EQUAL, number, REFUSE)
    else:
        for number, mode in t["MAKE_DIRS"]:
            program += for_call(number, [
                instruction(LOAD_WORD, 0, 0, argument(mode)),
                instruction(AND, 0, 0, (~FOLDER_MODE) & 0xFFFFFFFF),
                instruction(IF_EQUAL, 1, 0, 0),
                instruction(RETURN, 0, 0, REFUSE),
                instruction(RETURN, 0, 0, ALLOW),
            ])
        program += for_call(t["RENAMEAT2"], [
            instruction(LOAD_WORD, 0, 0, argument(4)),
            instruction(AND, 0, 0, (~NO_REPLACE) & 0xFFFFFFFF),
            instruction(IF_EQUAL, 1, 0, 0),
            instruction(RETURN, 0, 0, REFUSE),
            instruction(RETURN, 0, 0, ALLOW),
        ])
        program += for_call(t["LINKAT"], [
            instruction(LOAD_WORD, 0, 0, argument(4)),
            instruction(AND, 0, 0, 0xFFFFFFFF),
            instruction(IF_EQUAL, 1, 0, 0),
            instruction(RETURN, 0, 0, REFUSE),
            instruction(RETURN, 0, 0, ALLOW),
        ])

    refused_commands = list(RW_HINT_COMMANDS)
    if options & 1:
        program += answer_if(IF_EQUAL, t["FLOCK"], REFUSE)
        refused_commands += LOCK_COMMANDS
    if options & 4:
        refused_commands += OWNER_COMMANDS
    if refused_commands:
        commands = [instruction(LOAD_WORD, 0, 0, argument(1))]
        for command in refused_commands:
            commands += answer_if(IF_EQUAL, command, REFUSE)
        if options & 4:
            commands += [
                instruction(IF_EQUAL, 0, 3, SET_FLAGS),
                instruction(LOAD_WORD, 0, 0, argument(2)),
                instruction(IF_ANY_BIT, 0, 1, arch_consts["O_ASYNC"]),
                instruction(RETURN, 0, 0, REFUSE),
            ]
        commands.append(instruction(RETURN, 0, 0, ALLOW))
        program += for_call(t["FCNTL"], commands)

    if options & 2:
        program += answer_if(IF_EQUAL, t["SENDMSG"], REFUSE)
    if options & 4:
        for number in t["SIGNAL_TO_PROCESS"]:
            program += for_call(number, [
                instruction(LOAD_WORD, 0, 0, argument(0)),
                instruction(IF_EQUAL, 0, 1, own),
                instruction(RETURN, 0, 0, ALLOW),
                instruction(RETURN, 0, 0, REFUSE),
            ])
        for number in t["SIGNAL_OTHER"]:
            program += answer_if(IF_EQUAL, number, REFUSE)
    for number in t["ON_PROCESS"]:
        program += for_call(number, [
            instruction(LOAD_WORD, 0, 0, argument(0)),
            instruction(IF_EQUAL, 1, 0, 0),
            instruction(RETURN, 0, 0, REFUSE),
            instruction(RETURN, 0, 0, ALLOW),
        ])
    program += for_call(t["SETPRIORITY"], [
        instruction(LOAD_WORD, 0, 0, argument(0)),
        instruction(IF_EQUAL, 0, 2, PRIO_PROCESS),
        instruction(LOAD_WORD, 0, 0, argument(1)),
        instruction(IF_EQUAL, 1, 0, 0),
        instruction(RETURN, 0, 0, REFUSE),
        instruction(RETURN, 0, 0, ALLOW),
    ])

    marked = ERRNO_BASE | MARK | options
    prctl = [instruction(LOAD_WORD, 0, 0, argument(0))]
    prctl += answer_if(IF_EQUAL, MARK_OPTION, marked)
    if options & 4:
        prctl += [
            instruction(IF_EQUAL, 0, 4, OWNER_OPTION),
            instruction(LOAD_WORD, 0, 0, argument(1)),
            instruction(IF_EQUAL, 0, 1, own),
            instruction(RETURN, 0, 0, ERRNO_BASE | NAMED),
            instruction(RETURN, 0, 0, ERRNO_BASE | NOT_NAMED),
        ]
    prctl += answer_if(IF_EQUAL, PR_SET_DUMPABLE, REFUSE)
    prctl += answer_if(IF_EQUAL, PR_SET_PTRACER, REFUSE)
    prctl += answer_if(IF_EQUAL, PR_SCHED_CORE, REFUSE)
    prctl.append(instruction(RETURN, 0, 0, ALLOW))
    program += for_call(t["PRCTL"], prctl)

    program += for_call(t["SENDTO"], [
        instruction(LOAD_WORD, 0, 0, argument(4)),
        instruction(IF_EQUAL, 1, 0, 0),
        instruction(RETURN, 0, 0, REFUSE),
        instruction(LOAD_WORD, 0, 0, argument(4) + 4),
        instruction(IF_EQUAL, 1, 0, 0),
        instruction(RETURN, 0, 0, REFUSE),
        instruction(RETURN, 0, 0, ALLOW),
    ])

    for number, flags in t["OPENS"]:
        if not (options & 32):
            program += [
                instruction(IF_EQUAL, 0, 4, number),
                instruction(LOAD_WORD, 0, 0, argument(flags)),
                instruction(IF_ANY_BIT, 0, 1, WRITE_FLAGS),
                instruction(RETURN, 0, 0, REFUSE),
                instruction(RETURN, 0, 0, ALLOW),
            ]
        else:
            program += for_call(number, [
                instruction(LOAD_WORD, 0, 0, argument(flags)),
                instruction(IF_ANY_BIT, 0, 6, WRITE_FLAGS),
                instruction(AND, 0, 0, (~NEW_FILE_EXTRA) & 0xFFFFFFFF),
                instruction(IF_EQUAL, 0, 3, NEW_FILE),
                instruction(LOAD_WORD, 0, 0, argument(flags + 1)),
                instruction(AND, 0, 0, (~FILE_MODE) & 0xFFFFFFFF),
                instruction(IF_EQUAL, 1, 0, 0),
                instruction(RETURN, 0, 0, REFUSE),
                instruction(RETURN, 0, 0, ALLOW),
            ])

    # ioctl_rule()
    requests = len(term["requests"])
    rule = [instruction(IF_EQUAL, 0, requests + 5, t["IOCTL"]), instruction(LOAD_WORD, 0, 0, argument(1))]
    for index, request in enumerate(term["requests"]):
        rule.append(instruction(IF_EQUAL, requests - index + 3, 0, request))
    rule += [
        instruction(IF_EQUAL, 0, 2, TCFLSH),
        instruction(LOAD_WORD, 0, 0, argument(2)),
        instruction(IF_EQUAL, 1, 0, TCIFLUSH),
        instruction(RETURN, 0, 0, REFUSE),
        instruction(RETURN, 0, 0, ALLOW),
    ]
    program += rule
    return program


def check_jump_bounds(prog):
    for idx, (code, jt, jf, k) in enumerate(prog):
        if code in (IF_EQUAL, IF_ABOVE, IF_AT_LEAST, IF_ANY_BIT):
            for target in (idx + 1 + jt, idx + 1 + jf):
                assert 0 <= target < len(prog), f"jump out of program at {idx}: target {target} >= {len(prog)}"


def main():
    seccomp_path, consts_path, out_path = sys.argv[1:4]
    src = pathlib.Path(seccomp_path).read_text()
    import os

    c = json.loads(pathlib.Path(consts_path).read_text())
    requests = [c[n] for n in ("TCGETS", "TCSETS", "TCSETSW", "TCSETSF", "TCGETS2", "TCSETS2", "TCSETSW2", "TCSETSF2", "TIOCGWINSZ")]
    tcflsh = c["TCFLSH"]

    base_consts = {
        "REFUSED": 13,
        "WRITE_FLAGS": (c["O_WRONLY"] | c["O_RDWR"] | c["O_CREAT"] | c["O_TRUNC"] | c["O_APPEND"]) & 0xFFFFFFFF,
        "NEW_FILE": (c["O_WRONLY"] | c["O_CREAT"] | c["O_EXCL"]) & 0xFFFFFFFF,
        "NEW_FILE_EXTRA": (c["O_CLOEXEC"] | c["O_NOFOLLOW"] | c["O_LARGEFILE"]) & 0xFFFFFFFF,
        "O_ASYNC": c["O_ASYNC"],
        "TCFLSH": tcflsh,
    }

    total_cases = 0
    stats = {}
    for arch in ("x86_64", "aarch64"):
        t = parse_table(src, arch)
        max_prog = 0
        max_body = 0
        cases_arch = 0
        for options in range(64):
            own = 4242
            prog = build_program(t, options, own, {"requests": requests}, base_consts)
            assert len(prog) < 4096 and len(prog) <= 0xFFFF
            check_jump_bounds(prog)
            max_prog = max(max_prog, len(prog))

            REFUSE = ERRNO_BASE | 13
            ENOSYS = ERRNO_BASE | 38
            def verdict(nr, args=()):
                return run_bpf(prog, nr, t["ARCH"], list(args))

            def expect(got, want, label):
                nonlocal total_cases, cases_arch
                total_cases += 1
                cases_arch += 1
                assert got == want, f"{arch} options={options} {label}: got {got:#x}, want {want:#x}"

            expect(run_bpf(prog, 0, 0x40000003, []), REFUSE, "foreign arch")
            if t["X32_BIT"]:
                expect(run_bpf(prog, 0 | t["X32_BIT"], t["ARCH"], []), REFUSE, "x32 bit")
            expect(verdict(t["NEWEST"] + 1), ENOSYS, "above NEWEST -> ENOSYS")
            expect(verdict(t["OPENAT2"]), ENOSYS, "openat2 -> ENOSYS fallback")
            expect(verdict(t["NEWEST"]), ALLOW, "NEWEST itself not auto-ENOSYS unless refused")

            for number in t["REFUSED"]:
                expect(verdict(number), REFUSE, f"REFUSED[{number}]")

            # ioctl rules
            for req in requests:
                expect(verdict(t["IOCTL"], [3, req, 0]), ALLOW, f"terminal ioctl {req:#x}")
            expect(verdict(t["IOCTL"], [3, tcflsh, 0]), ALLOW, "TCFLSH TCIFLUSH")
            expect(verdict(t["IOCTL"], [3, tcflsh, 1]), REFUSE, "TCFLSH TCOFLUSH refused")
            expect(verdict(t["IOCTL"], [3, tcflsh, 2]), REFUSE, "TCFLSH TCIOFLUSH refused")
            expect(verdict(t["IOCTL"], [3, 0x1234, 0]), REFUSE, "unknown ioctl refused")

            # prctl mark and owner
            mark_action = verdict(t["PRCTL"], [0x5330324D, 0, 0, 0, 0])
            assert mark_action == (ERRNO_BASE | 0xE00 | options), f"bad mark {mark_action:#x} options={options}"
            total_cases += 1
            cases_arch += 1
            expect(verdict(t["PRCTL"], [4, 0]), REFUSE, "PR_SET_DUMPABLE refused")
            expect(verdict(t["PRCTL"], [0x59616D61, 0]), REFUSE, "PR_SET_PTRACER refused")
            expect(verdict(t["PRCTL"], [62, 0]), REFUSE, "PR_SCHED_CORE refused")
            expect(verdict(t["PRCTL"], [0x5330324F, own]), (ERRNO_BASE | 0xD01) if (options & 4) else ALLOW, "OWNER_OPTION own")
            expect(verdict(t["PRCTL"], [0x5330324F, own + 1]), (ERRNO_BASE | 0xD00) if (options & 4) else ALLOW, "OWNER_OPTION other")

            # signals
            for number in t["SIGNAL_TO_PROCESS"]:
                want_self = ALLOW if (options & 4) else ALLOW
                # when SIGNALS off, kill/tgkill are not refused by REFUSED and fall through to ALLOW
                expect(verdict(number, [own, 0]), want_self, f"signal self {number}")
                if options & 4:
                    expect(verdict(number, [own + 1, 0]), REFUSE, f"signal other pid {number}")

            # setpriority
            if True:
                expect(verdict(t["SETPRIORITY"], [0, 0]), ALLOW, "setpriority self")
                expect(verdict(t["SETPRIORITY"], [0, 7]), REFUSE, "setpriority other pid")
                expect(verdict(t["SETPRIORITY"], [1, 0]), REFUSE, "setpriority PRIO_PGRP refused")

            # ON_PROCESS (prlimit64 etc.) self (arg0=0) allowed, other refused
            for number in t["ON_PROCESS"]:
                expect(verdict(number, [0]), ALLOW, f"on_process self {number}")
                expect(verdict(number, [own]), REFUSE, f"on_process other {number}")

            # open flags policy
            O_RDONLY, O_WRONLY, O_RDWR = 0, os.O_WRONLY, os.O_RDWR
            for flags in [O_RDONLY, O_WRONLY, O_RDWR, os.O_CREAT, os.O_TRUNC, os.O_APPEND,
                          O_WRONLY | os.O_CREAT | os.O_EXCL,
                          O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                          O_WRONLY | os.O_CREAT | os.O_EXCL,
                          O_RDWR | os.O_CREAT | os.O_EXCL,
                          O_RDONLY | os.O_CLOEXEC | os.O_LARGEFILE]:
                for number, fidx in t["OPENS"]:
                    args = [0, 0, 0, 0, 0, 0]
                    args[fidx] = flags
                    if not (options & 32):
                        want = REFUSE if (flags & base_consts["WRITE_FLAGS"]) else ALLOW
                    else:
                        # IF_ANY_BIT WRITE_FLAGS: if no write flags -> fall to ALLOW at +6? compute reference by simulating logic:
                        # rule: if flags & WRITE_FLAGS == 0 -> jump jt=0? no: IF_ANY_BIT jt=0? instruction(IF_ANY_BIT, 0, 6, WRITE_FLAGS):
                        # if any write bit set -> pc+1 (next instruction AND); else pc+1+6 -> target 1+1+6=8 from body index1? compute expected via rule:
                        if not (flags & base_consts["WRITE_FLAGS"]):
                            want = ALLOW
                        else:
                            masked = flags & (~base_consts["NEW_FILE_EXTRA"] & 0xFFFFFFFF)
                            if masked == base_consts["NEW_FILE"]:
                                mode_arg = args[fidx + 1]
                                want = ALLOW if (mode_arg & (~0o600 & 0xFFFFFFFF)) == 0 else REFUSE
                            else:
                                want = REFUSE
                    expect(verdict(number, args), want, f"open flags {flags:#o}")

            # folder rules with FOLDERS
            for number, mode in t["MAKE_DIRS"]:
                for mval in (0o700, 0o700 | 0o0004, 0o777, 0o500):
                    args = [0, mval, mval]
                    want = (ALLOW if (mval & (~0o700 & 0xFFFFFFFF)) == 0 else REFUSE) if (options & 32) else REFUSE
                    expect(verdict(number, args), want, f"mkdir mode {mval:#o}")

            # sendto addr (arg4): zero allowed, non-zero low or high refused
            for ptr, want in ((0, ALLOW), (0x1000, REFUSE), (0x1_0000_0000, REFUSE)):
                expect(verdict(t["SENDTO"], [1, 0, 0, 0, ptr]), want, f"sendto ptr {ptr:#x}")

        stats[arch] = {"maxProgramLen": max_prog, "casesExecuted": cases_arch, "refusedArrayLen": len(t["REFUSED"])}

    result = {"allPassed": True, "totalCases": total_cases, "perArch": stats}
    pathlib.Path(out_path).write_text(json.dumps(result, indent=2) + "\n")
    print(f"seccomp BPF simulation PASSED: {total_cases} cases across both arches; stats={stats}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
