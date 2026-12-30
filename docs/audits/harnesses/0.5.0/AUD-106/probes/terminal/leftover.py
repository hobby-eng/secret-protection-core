"""How much of a paste reaches the next reader, or shows, once each way out put the terminal back."""
import sys, time
from ptylib import *

def raw_queue(slave):
    # As a command that was reading a password leaves it: single keys, no echo.
    def change(now):
        now[3] &= ~(termios.ECHO | termios.ICANON)
        now[6][termios.VMIN], now[6][termios.VTIME] = 1, 0
    attr(slave, change)

for mode in sys.argv[1:] or ["input", "state", "state-raw", "echo", "signal", "exit"]:
    for size in (100, 4000, 4095, 4096, 4097, 5000, 6000, 8000, 12000, 16000, 30000):
        for ending in (b"", b"\n"):
            run = Run(mode.split("-")[0])
            if not run.until(b"ready"):
                print(mode, size, "not ready", run.said); run.end(); run.close(); continue
            if mode == "state-raw":
                raw_queue(run.slave)
            seen = len(run.shown)
            paste = b"q" * (size - len(ending)) + ending
            took = run.type(paste)
            time.sleep(0.05)
            while run.pump(0.01):
                pass
            before = len(run.shown)
            run.go()
            code = run.end()
            said = run.said.decode(errors="replace").split("\n")
            left = [s for s in said if s.startswith("left")]
            print(f"{mode:10} paste {size:6} end {ending!r:6} taken {took:6} shown before {run.shown[seen:before].count(b'q'):6} "
                  f"after {run.shown[before:].count(b'q'):6} next reader {left} said {said[1:2]} exit {code} settings back {run.before == run.after or mode=='state-raw'}")
            run.close()
