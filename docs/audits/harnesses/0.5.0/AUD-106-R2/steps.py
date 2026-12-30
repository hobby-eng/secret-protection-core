"""steps.py KEYS WORK [twice]: how often one signal, sent to a program alone, is passed on to the command that it
runs by `run_passing_stop_signals`, where it comes at any single instruction between the last of the system's calls
that starts the relay of the signals and the wait for the command. KEYS is the program `keys` of probes/.

No call lies between the two, so early.py cannot reach this place: there the handler already sends the signal on by
itself, and the start of the command still looks for one that came earlier. By ptrace one run for each instruction
stops the main thread there and sends it one SIGINT. The return from its handler waits until the relay has sent
what it was given, since two that wait together would go as one. Counted is each `pidfd_send_signal` with SIGINT.

Exit 1 where one signal went out other than once. With `twice`, for a build of a release that has the fault, exit 1
where none went out twice: the check is able to see it. Linux on x86-64 alone."""
import collections, concurrent.futures, ctypes, os, shutil, signal, sys, tempfile, time

TRACEME, PEEK, GETREGS, STEP, SYSCALL, OPTIONS = 0, 1, 12, 9, 24, 0x4200
SYSGOOD, CLONE, EXITKILL, WALL = 1, 8, 0x100000, 0x40000000
RT_SIGRETURN, TGKILL, WAITID, PIDFD_SEND_SIGNAL, PIDFD_OPEN = 15, 234, 247, 424, 434
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in
                "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi call rip cs eflags rsp ss fs gs ds es f g".split()]


def ptrace(what, thread, data=0):
    if libc.ptrace(what, thread, None, data) < 0:
        raise OSError(ctypes.get_errno(), f"ptrace {what}")


def registers(thread):
    found = Registers()
    if libc.ptrace(GETREGS, thread, None, ctypes.addressof(found)) < 0:
        raise OSError(ctypes.get_errno(), "PTRACE_GETREGS")
    return found


def run(keys, work, last, at):
    """One run. LAST is the number of the last call before the wait, counted from `pidfd_open`; None finds it. AT is
    the instruction after it at which the signal comes; None counts them. Gives (LAST or the count, passed on)."""
    folder = tempfile.mkdtemp(dir=work)
    main = os.fork()
    if main == 0:
        try:
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            for stream in (1, 2):
                os.dup2(os.open("/dev/null", os.O_RDWR), stream)
            libc.ptrace(TRACEME, 0, None, None)
            os.execv(keys, [keys, "parent", "front", folder, "foreign", folder, "40"])
        finally:
            os._exit(127)
    os.waitpid(main, 0)
    ptrace(OPTIONS, main, SYSGOOD | CLONE | EXITKILL)
    ptrace(SYSCALL, main)
    inside, since, sent, answer, held = set(), None, 0, None, 0
    while True:
        if held:  # the main thread at the return from its handler, until the relay has sent
            if sent or time.monotonic() > held:
                held = 0
                ptrace(SYSCALL, main)
                continue
            thread, status = os.waitpid(-1, WALL | os.WNOHANG)
            if thread == 0:
                time.sleep(0.0002)
                continue
        else:
            thread, status = os.waitpid(-1, WALL)
        if not os.WIFSTOPPED(status):
            if thread == main:
                shutil.rmtree(folder)
                return answer, sent
            continue
        stop, pass_it = os.WSTOPSIG(status), 0
        if stop == signal.SIGTRAP | 0x80:
            now = registers(thread)
            entry = thread not in inside
            (inside.add if entry else inside.discard)(thread)
            if entry and now.call == PIDFD_SEND_SIGNAL and now.rsi == signal.SIGINT:
                sent += 1
            if thread == main and entry:
                if now.call == PIDFD_OPEN:
                    since = 0
                elif since is not None:
                    since += 1
                    if now.call == WAITID and now.rdi == 1 and last is None and answer is None:
                        answer = since - 1
                if now.call == RT_SIGRETURN and at is not None and answer is not None:
                    held = time.monotonic() + 0.05
                    continue
            elif thread == main and last is not None and since == last and answer is None:
                answer = 0
                while at is None or answer < at:
                    now = registers(main)
                    if now.rax == WAITID and libc.ptrace(PEEK, main, now.rip, None) & 0xFFFF == 0x050F:
                        break
                    ptrace(STEP, main)
                    _, status = os.waitpid(main, WALL)
                    assert os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTRAP, hex(status)
                    answer += 1
                if at is not None:
                    assert answer == at, "the way to the wait was shorter in this run"
                    libc.syscall(TGKILL, main, main, signal.SIGINT)
        elif stop not in (signal.SIGTRAP, signal.SIGSTOP):
            pass_it = stop
        ptrace(SYSCALL, thread, pass_it)


def main():
    keys, work, twice = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2]), sys.argv[3:] == ["twice"]
    os.makedirs(work, exist_ok=True)
    with concurrent.futures.ProcessPoolExecutor(min(12, os.cpu_count())) as pool:
        last = pool.submit(run, keys, work, None, None).result()[0]
        count = pool.submit(run, keys, work, last, None).result()[0]
        told = [one.result()[1] for one in [pool.submit(run, keys, work, last, at) for at in range(count + 1)]]
    for times, places in sorted(collections.Counter(told).items()):
        at = [place for place, one in enumerate(told) if one == times]
        print(f"passed on {times} time(s): the signal at {places} of {count + 1} instructions, the first {at[0]}, the last {at[-1]}")
    wrong = 2 not in told if twice else set(told) != {1}
    print("exit", int(wrong))
    return wrong


if __name__ == "__main__":
    sys.exit(main())
