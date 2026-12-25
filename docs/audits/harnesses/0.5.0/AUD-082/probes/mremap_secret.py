"""SEC001, the way of the proposed repair: can a mapping of secret memory be moved between the guard pages of a
reservation? Linux x86-64, synthetic bytes, under a second."""
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = libc.mremap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
FAILED = ctypes.c_void_p(-1).value
PAGE, SIZE = os.sysconf("SC_PAGESIZE"), 16 << 10

def maps(low, high):
    for line in open("/proc/self/maps"):
        a, b = (int(x, 16) for x in line.split()[0].split("-"))
        if a < high and b > low:
            yield f"{a - low:#x}-{b - low:#x} {line.split()[1]} {' '.join(line.split()[5:]) or 'anonymous'}"

fd = libc.syscall(447, os.O_CLOEXEC)
assert fd >= 0, os.strerror(ctypes.get_errno())
os.ftruncate(fd, SIZE)
free = libc.mmap(None, SIZE, 3, 1, fd, 0)
assert free != FAILED, "secret file refused: " + os.strerror(ctypes.get_errno())
base = libc.mmap(None, SIZE + 2 * PAGE, 0, 0x22, -1, 0)
assert base != FAILED
moved = libc.mremap(free, SIZE, SIZE, 1 | 2, base + PAGE)
print(os.uname().release, "moved:", moved == base + PAGE, "" if moved != FAILED else os.strerror(ctypes.get_errno()))
if moved != FAILED:
    ctypes.memset(moved, 0xA5, SIZE)
    print("written and read:", ctypes.string_at(moved, SIZE) == b"\xa5" * SIZE)
    print("MADV_DONTFORK:", libc.madvise(moved, SIZE, 10) == 0)
print("the reservation:", list(maps(base, base + SIZE + 2 * PAGE)))
print("released:", libc.munmap(base, SIZE + 2 * PAGE) == 0)
os.close(fd)
