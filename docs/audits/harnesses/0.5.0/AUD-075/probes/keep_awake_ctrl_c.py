import os, pty, select, subprocess, sys, time
REASON = "AUD-075 synthetic probe"
def listed():
    out = subprocess.run(["/usr/bin/systemd-inhibit", "--list", "--no-pager", "--no-legend"], capture_output=True, text=True).stdout
    return any(REASON in line for line in out.splitlines())
def helpers(pid):
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                stat = open(f"/proc/{name}/stat").read()
                comm = stat[stat.index("(")+1:stat.rindex(")")]
                rest = stat[stat.rindex(")")+2:].split()
                if int(rest[3]) == pid and int(name) != pid:  # its session
                    found.append((int(name), comm, rest[0], "pgrp", int(rest[2])))
            except (OSError, ValueError):
                pass
    return found
def read_until(fd, text, seconds):
    got = b""
    end = time.time() + seconds
    while text not in got and time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try:
                got += os.read(fd, 4096)
            except OSError:
                break
    return got.decode(errors="replace")
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1]])
print(read_until(fd, b"hold: ", 8), read_until(fd, b"\n", 1), end="")
time.sleep(0.3)
print("program", pid, "listed before Ctrl+C:", listed(), helpers(pid))
os.write(fd, b"\x03")
print(read_until(fd, b"going on", 2))
time.sleep(1)
print("listed after Ctrl+C:", listed(), helpers(pid))
os.write(fd, b"go\n")
print(read_until(fd, b"value is still held", 2), read_until(fd, b"\n", 1))
os.write(fd, b"end\n")
print(read_until(fd, b"dropped", 3))
_, status = os.waitpid(pid, 0)
print("status", status)
