"""Where a byte that is no UTF-8 stands in what is typed: what shows of the rest, and what the next reader gets."""
import time
from ptylib import *
CASES = {
    "Latin-1 letter in the middle": "geheim\u00dfwort\r".encode("latin-1"),
    "KOI8-R word": "\u043f\u0430\u0440\u043e\u043b\u044c-secret\r".encode("koi8-r"),
    "Latin-1 letter last, then Enter": "geheim\u00df\r".encode("latin-1"),
    "the same word in UTF-8": "geheim\u00dfwort\r".encode(),
}
for name, keys in CASES.items():
    run = Run("line", 64, controlling=True)
    run.until(b"start"); run.hidden()
    before = len(run.shown)
    for key in keys:
        os.write(run.master, bytes([key]))
        time.sleep(0.03)
        run.pump(0.0)
    code = run.end(3)
    os.set_blocking(run.slave, False)
    try:
        left = os.read(run.slave, 100)
    except BlockingIOError:
        left = b""
    print(f"{name:32} said {run.said.split(b'start')[-1].strip()!r}, shown {run.shown[before:]!r}, next reader gets {left!r}")
    run.close()
