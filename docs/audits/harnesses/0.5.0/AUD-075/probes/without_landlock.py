"""Runs `PROGRAM ARGUMENTS...` under a seccomp filter that answers landlock_create_ruleset (444)
with ENOSYS, as a kernel without Landlock does; x86-64 Linux. For finding 7: run the isolation
suite under it and read the lines of "a file reserved before isolation is filled after it" and
"a granted folder is filled after isolation, which refuses to remove an empty one"."""
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
LOAD, JUMP_EQUAL, RETURN = 0x20, 0x15, 0x06
ALLOW, ENOSYS = 0x7FFF0000, 0x00050000 | 38
def step(code, true, false, value):
    return struct.pack("HBBI", code, true, false, value)
rules = [
    step(LOAD, 0, 0, 4),                    # the architecture
    step(JUMP_EQUAL, 0, 2, 0xC000003E),     # x86-64
    step(LOAD, 0, 0, 0),                    # the number of the call
    step(JUMP_EQUAL, 1, 0, 444),
    step(RETURN, 0, 0, ALLOW),
    step(RETURN, 0, 0, ENOSYS),
]
code = ctypes.create_string_buffer(b"".join(rules))
class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
program = Program(len(rules), ctypes.cast(code, ctypes.c_void_p).value)
assert libc.prctl(38, 1, 0, 0, 0) == 0, "no_new_privs"
assert libc.prctl(22, 2, ctypes.byref(program), 0, 0) == 0, os.strerror(ctypes.get_errno())
os.execvp(sys.argv[1], sys.argv[1:])
