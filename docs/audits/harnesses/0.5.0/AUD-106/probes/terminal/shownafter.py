"""A private screen up, and a key or signal that ends the program: is what it showed left on the terminal?"""
import signal, time
from ptylib import *
LEAVE = b"\x1b[2J\x1b[H\x1b[?1049l"
for what, send in (("Ctrl+C typed", b"\x03"), ("Ctrl+\\ typed", b"\x1c"), ("SIGTERM", signal.SIGTERM), ("Enter-like end", None)):
    run = Run("screen", controlling=True)
    run.until(b"ready")
    if send is None:
        run.go()
    elif isinstance(send, bytes):
        os.write(run.master, send)
    else:
        run.child.send_signal(send)
    code = run.end(5)
    print(f"{what:16} exit {code}: screen {'left and cleared' if run.shown.endswith(LEAVE) else 'STILL UP with ' + repr(run.shown[-24:])}, settings same {run.before == run.after}")
    run.close()
