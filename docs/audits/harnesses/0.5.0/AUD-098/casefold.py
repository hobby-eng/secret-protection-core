"""Sets the casefold flag on a new folder of a tmpfs mounted with casefold,strict_encoding."""
import fcntl, os, struct, sys
os.mkdir(sys.argv[1]); fd = os.open(sys.argv[1], os.O_RDONLY)
flags = struct.unpack("l", fcntl.ioctl(fd, 0x80086601, struct.pack("l", 0)))[0]
fcntl.ioctl(fd, 0x40086602, struct.pack("l", flags | 0x40000000))
