#!/usr/bin/env python3
"""A FUSE file system that shows the folder SHOWN at MOUNT and goes by paths, as EncFS, gocryptfs and
mergerfs do: every request looks its path up beneath SHOWN again, so that once SHOWN is gone, as with
the drive it lies on, nothing is found any more, the folders a program holds open neither. A file that
is removed while it is open is renamed and goes with its last handle, as libfuse has it.

    path_fuse.py SHOWN MOUNT [open]     serves until the mount is gone; needs fusermount3, not root

With `open` it keeps no access rights, as FAT: all it shows is everyone's, whatever it was made with.
It speaks the kernel's protocol itself (version 7.31), so that no FUSE library is needed."""
import errno, os, socket, stat, struct, subprocess, sys

shown, mount = map(os.path.abspath, sys.argv[1:3])
without_rights = sys.argv[3:] == ["open"]
ours, theirs = socket.socketpair()
subprocess.run(["fusermount3", "-o", "rw,nosuid,nodev,fsname=path_fuse,subtype=path_fuse", "--", mount],
               env=dict(os.environ, _FUSE_COMMFD=str(theirs.fileno())), pass_fds=[theirs.fileno()], check=True)
device = socket.recv_fds(ours, 1, 1)[1][0]
if os.fork():
    os._exit(0)                          # the mount is there: whoever started this goes on

nodes = {1: (None, "")}                  # number: (the folder above it, its name), or None once removed
numbers = {}                             # the other way round
opened = {}                              # handle: (descriptor, node)
listed = {}                              # handle of a folder: its entries
hidden = {}                              # node: the name a removed file got while it is open
later = iter(range(2, 1 << 60))


def path(node, name=None):
    parts = [] if name is None else [name]
    while node != 1:
        if nodes.get(node) is None:
            raise FileNotFoundError(errno.ENOENT, "a node removed")
        node, part = nodes[node]
        parts.append(part)
    return os.path.join(shown, *reversed(parts))


def number(above, name):
    if (above, name) not in numbers:
        numbers[above, name] = next(later)
        nodes[numbers[above, name]] = (above, name)
    return numbers[above, name]


def forget(above, name):
    node = numbers.pop((above, name), None)
    if node is not None and nodes.get(node) == (above, name):
        nodes[node] = None


def attributes(found):
    ns = lambda at: (at // 10**9, at % 10**9)
    (a, an), (m, mn), (c, cn) = map(ns, (found.st_atime_ns, found.st_mtime_ns, found.st_ctime_ns))
    mode = found.st_mode | 0o777 if without_rights else found.st_mode
    return struct.pack("<6Q10I", found.st_ino, found.st_size, found.st_blocks, a, m, c, an, mn, cn,
                       mode, found.st_nlink, found.st_uid, found.st_gid, 0, 4096, 0)


def entry(above, name):
    found = os.lstat(path(above, name))
    return struct.pack("<4Q2I", number(above, name), 0, 1, 1, 0, 0) + attributes(found)


def names(data):
    return [part.decode() for part in data.split(b"\0")[:-1]]


def keep(descriptor, node):
    handle = next(later)
    opened[handle] = (descriptor, node)
    return struct.pack("<QIi", handle, 0, 0)


def remove(node, name):
    held = numbers.get((node, name))
    if any(of == held for _, of in opened.values()):
        new = f".fuse_hidden{held:08x}"
        os.rename(path(node, name), path(node, new))
        numbers.pop((node, name))
        nodes[held] = (node, new)
        numbers[node, new] = held
        hidden[held] = True
    else:
        os.unlink(path(node, name))
        forget(node, name)


def release(handle):
    descriptor, node = opened.pop(handle)
    os.close(descriptor)
    if hidden.get(node) and not any(of == node for _, of in opened.values()):
        above, name = nodes[node]
        try:
            os.unlink(path(node))
        except OSError:
            pass                         # nobody is told, as with libfuse
        forget(above, name)
        del hidden[node]


def rename(node, to_node, old, new, flags):
    if flags & ~1:
        raise OSError(errno.EINVAL, "flags")
    if flags & 1 and os.path.lexists(path(to_node, new)):
        raise FileExistsError(errno.EEXIST, new)
    os.rename(path(node, old), path(to_node, new))
    forget(to_node, new)
    moved = numbers.pop((node, old), None)
    if moved is not None:
        nodes[moved] = (to_node, new)
        numbers[to_node, new] = moved


def answer(code, node, data):
    if code == 1:                        # LOOKUP
        return entry(node, *names(data))
    if code == 3:                        # GETATTR
        return struct.pack("<Q2I", 1, 0, 0) + attributes(os.lstat(path(node)))
    if code == 4:                        # SETATTR
        valid, _, handle, size = struct.unpack_from("<2I2Q", data)
        mode = struct.unpack_from("<I", data, 68)[0]
        if valid & 1 and not without_rights:
            os.chmod(path(node), stat.S_IMODE(mode))
        if valid & 8:
            os.truncate(opened[handle][0] if valid & 64 else path(node), size)
        return struct.pack("<Q2I", 1, 0, 0) + attributes(os.lstat(path(node)))
    if code == 5:                        # READLINK
        return os.readlink(path(node)).encode()
    if code == 6:                        # SYMLINK
        name, to = names(data)
        os.symlink(to, path(node, name))
        return entry(node, name)
    if code == 8:                        # MKNOD: a pipe, a socket or a file
        mode, of, umask, _ = struct.unpack_from("<4I", data)
        (name,) = names(data[16:])
        os.mknod(path(node, name), mode & ~umask, of)
        return entry(node, name)
    if code == 9:                        # MKDIR
        mode, umask = struct.unpack_from("<2I", data)
        (name,) = names(data[8:])
        os.mkdir(path(node, name), mode & ~umask)
        return entry(node, name)
    if code == 10:                       # UNLINK
        return remove(node, *names(data))
    if code == 11:                       # RMDIR
        (name,) = names(data)
        os.rmdir(path(node, name))
        return forget(node, name)
    if code == 12:                       # RENAME
        return rename(node, *struct.unpack_from("<Q", data), *names(data[8:]), 0)
    if code == 45:                       # RENAME2
        to_node, flags, _ = struct.unpack_from("<Q2I", data)
        return rename(node, to_node, *names(data[16:]), flags)
    if code == 13:                       # LINK
        (old,), (name,) = struct.unpack_from("<Q", data), names(data[8:])
        os.link(path(old), path(node, name), follow_symlinks=False)
        return entry(node, name)
    if code in (14, 27):                 # OPEN, OPENDIR
        flags = struct.unpack_from("<I", data)[0] & (os.O_ACCMODE | os.O_APPEND | os.O_TRUNC)
        return keep(os.open(path(node), flags | (os.O_DIRECTORY if code == 27 else 0)), node)
    if code == 35:                       # CREATE
        flags, mode, umask, _ = struct.unpack_from("<4I", data)
        (name,) = names(data[16:])
        flags &= os.O_ACCMODE | os.O_EXCL | os.O_TRUNC | os.O_APPEND
        made = os.open(path(node, name), flags | os.O_CREAT, mode & ~umask)
        return entry(node, name) + keep(made, number(node, name))
    if code == 15:                       # READ
        handle, offset, size = struct.unpack_from("<2QI", data)
        return os.pread(opened[handle][0], size, offset)
    if code == 16:                       # WRITE
        handle, offset, size = struct.unpack_from("<2QI", data)
        return struct.pack("<2I", os.pwrite(opened[handle][0], data[40:40 + size], offset), 0)
    if code == 17:                       # STATFS
        of = os.statvfs(shown)
        return struct.pack("<5Q4I6I", of.f_blocks, of.f_bfree, of.f_bavail, of.f_files, of.f_ffree,
                           of.f_bsize, of.f_namemax, of.f_frsize, 0, *[0] * 6)
    if code in (18, 29):                 # RELEASE, RELEASEDIR
        listed.pop(struct.unpack_from("<Q", data)[0], None)
        return release(struct.unpack_from("<Q", data)[0])
    if code in (20, 30):                 # FSYNC, FSYNCDIR
        return os.fsync(opened[struct.unpack_from("<Q", data)[0]][0])
    if code == 28:                       # READDIR
        handle, offset, size = struct.unpack_from("<2QI", data)
        if offset == 0:
            listed[handle] = [".", ".."] + os.listdir(path(node))
        out = b""
        for at, name in enumerate(listed[handle][offset:], offset + 1):
            raw = name.encode()
            one = struct.pack("<2Q2I", at, at, len(raw), 0) + raw + b"\0" * (-len(raw) % 8)
            if len(out) + len(one) > size:
                break
            out += one
        return out
    if code in (25, 34):                 # FLUSH, ACCESS
        return None
    raise OSError(errno.ENOSYS, "not served")


while True:
    try:
        request = os.read(device, 1 << 20)
    except OSError as error:
        if error.errno in (errno.EINTR, errno.EAGAIN, errno.ENOENT):
            continue
        break                            # ENODEV: unmounted
    length, code, unique, node = struct.unpack_from("<2I2Q", request)
    data = request[40:length]
    if code in (2, 36, 42):              # FORGET, INTERRUPT, BATCH_FORGET: no answer
        continue
    if code == 26:                       # INIT
        out = struct.pack("<4I2H2I2H2I", 7, 31, 65536, 0, 0, 0, 65536, 1, 0, 0, 0, 0).ljust(64, b"\0")
        error = 0
    else:
        try:
            out, error = answer(code, node, data) or b"", 0
        except OSError as failed:
            out, error = b"", failed.errno
    if os.environ.get("PATH_FUSE_TRACE"):
        print(code, node, data[-40:], errno.errorcode.get(error, 0), file=sys.stderr, flush=True)
    try:
        os.write(device, struct.pack("<IiQ", 16 + len(out), -error, unique) + out)
    except OSError as failed:
        if failed.errno != errno.ENOENT:  # ENOENT: the request was interrupted
            raise
