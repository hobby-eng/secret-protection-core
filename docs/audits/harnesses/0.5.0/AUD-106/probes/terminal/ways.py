"""The terminal's whole settings, byte for byte, before and after each way out, from odd settings too."""
import signal, sys, time
from ptylib import *
RELEASE = os.path.join(PROGRAMS, "release/child")
LEAVE = b"\x1b[2J\x1b[H\x1b[?1049l"

def plain(slave):
    pass

def odd(slave):
    def change(now):
        now[0] = termios.BRKINT | termios.ICRNL | termios.INLCR * 0 | termios.IXON | termios.IXANY | termios.IXOFF | termios.PARMRK | termios.INPCK | termios.ISTRIP | termios.IUCLC | termios.IMAXBEL | termios.IGNPAR
        now[1] = termios.OPOST | termios.ONLCR | termios.ONOCR | termios.TAB3
        now[3] = termios.ISIG | termios.ICANON | termios.ECHO | termios.ECHOE | termios.ECHONL | termios.ECHOPRT | termios.TOSTOP | termios.NOFLSH | termios.IEXTEN
        now[6][termios.VMIN], now[6][termios.VTIME] = 3, 7
        now[6][termios.VINTR], now[6][termios.VERASE], now[6][termios.VEOL2], now[6][termios.VLNEXT] = b"\x07", b"\x08", b"\x1e", b"\x00"
        now[4], now[5] = termios.B9600, termios.B9600
    attr(slave, change)

def raw(slave):
    def change(now):
        now[0] &= ~(termios.ICRNL | termios.IXON)
        now[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG)
        now[6][termios.VMIN], now[6][termios.VTIME] = 0, 5
    attr(slave, change)

def no_echo(slave):
    attr(slave, lambda now: now.__setitem__(3, now[3] & ~termios.ECHO))

bad = 0
def result(name, how, run, code, want=None, screen=False):
    global bad
    same = run.before == run.after
    left = not screen or (run.shown.count(b"\x1b[?1049h") == 1 and run.shown.count(LEAVE) == 1)
    said = run.said.decode(errors="replace").strip().replace("\n", " | ")[:70]
    good = same and left and (want is None or want in said)
    bad += not good
    print(f"{'ok ' if good else 'BAD'} {name:26} {how:8} exit {code} settings {'same' if same else 'CHANGED'}{'' if left else ' SCREEN NOT LEFT'} said {said!r}")
    if not same:
        print("   before", run.before.hex(), "\n   after ", run.after.hex())
    run.close()

for how, change in (("plain", plain), ("odd", odd), ("raw", raw), ("no echo", no_echo)):
    for name, cap, keys, want in (
        ("enter", 64, b"abc\r", "Ok(Entered) 616263"),
        ("ctrl+c", 64, b"abc\x03", "Ok(Cancelled)"),
        ("ctrl+d", 64, b"\x04", "Ok(EndOfInput)"),
        ("ctrl+z", 64, b"\x1a", "Ok(EndOfInput)"),
        ("exactly the limit", 4, b"abcd\r", "Ok(Entered) 61626364"),
        ("one more", 4, b"abcde\r", "Err(InvalidInput)"),
        ("one more, taken back", 4, b"abcde\x7f\r", "Ok(Entered) 61626364"),
        ("a limit inside a character", 4, "abc\u00e9\r".encode(), "Err(InvalidInput)"),
        ("a NUL", 64, b"a\0b\r", "Err(InvalidData)"),
        ("no UTF-8", 64, b"a\xff\xfeb\r", "Err(InvalidData)"),
        ("a lines paste", 64, b"abc\rsecond\rthird\r", "Ok(Entered) 616263"),
        ("a bracketed paste", 64, b"\x1b[200~abc def\x1b[201~\r", "Ok(Entered) " + b"abc def".hex()),
        ("ctrl+u", 64, b"wrong\x15abc\r", "Ok(Entered) 616263"),
    ):
        run = Run("line", cap, controlling=True, odd=change)
        run.until(b"start"); run.hidden()
        os.write(run.master, keys)
        result(name, how, run, run.end(), want)
    for child, build in ((CHILD, "unwind"), (RELEASE, "abort")):
        if not os.path.exists(child):
            continue
        for mode, screen in (("input", False), ("echo", False), ("exit", False), ("panic", True), ("abort", True), ("screen", True)):
            run = Run(mode, controlling=True, odd=change, child=child)
            run.until(b"ready"); run.go()
            result(f"{mode}, {build}", how, run, run.end(), None, screen)
    # The window goes while a line is read: the program ends by itself.
    run = Run("line", 64, controlling=True, odd=change)
    run.until(b"start"); run.hidden()
    os.write(run.master, b"abc")
    start = time.monotonic()
    os.close(run.master)
    while run.child.poll() is None and time.monotonic() - start < 5:
        time.sleep(0.01)
    code = run.child.poll()
    print("closed window", how, "exit", code, "within", round(time.monotonic() - start, 2), "s")
    if code is None:
        bad += 1; run.child.kill(); run.child.wait()
print("bad", bad)
