"""Holds one page of Linux secret memory (public zeros) for the seconds given, then exits."""
import ctypes, mmap, os, sys, time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
fd = libc.syscall(447, 0)  # memfd_secret
if fd < 0:
    sys.exit(f"memfd_secret: errno {ctypes.get_errno()}")
os.ftruncate(fd, 4096)
area = mmap.mmap(fd, 4096)
area[0] = 1  # the first touch charges the page
print("holding", flush=True)
time.sleep(float(sys.argv[1]))
