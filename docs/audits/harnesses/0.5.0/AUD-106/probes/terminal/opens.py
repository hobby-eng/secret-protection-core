"""Which files a hidden reading opens, as strace sees them."""
from ptylib import *
run = Run("-qq", "-f", "-o", os.path.join(HERE, "opens.trace"), "-e", "trace=open,openat,openat2,read,write", CHILD, "line", 64, child="/usr/bin/strace", controlling=True)
run.until(b"start"); run.hidden()
os.write(run.master, b"abc\r")
print(run.end(), run.said)
