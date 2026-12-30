"""killed.py PROGRAM FOLDER: a save of `one` ended by SIGKILL as it asks the drive to keep the file, and what
lies there afterwards; then what remove_left of a later process names. The control ends by itself."""
import os, stat, subprocess, sys

program, root = sys.argv[1], sys.argv[2]


def listing(folder):
    found = []
    for at, folders, files in os.walk(folder):
        for name in folders + files:
            path = os.path.join(at, name)
            seen = os.lstat(path)
            words = open(path, "rb").read() if stat.S_ISREG(seen.st_mode) else b""
            found.append((stat.filemode(seen.st_mode), os.path.relpath(path, folder), words))
    return sorted(found, key=lambda one: one[1])


os.mkdir(root)
for name, options in (("control", []), ("killed", ["-e", "inject=fsync:signal=SIGKILL:when=1"])):
    folder = os.path.join(root, name)
    os.mkdir(folder, 0o700)
    done = subprocess.run(["strace", "-f", "-qq", "-o", "/dev/null", "-e", "trace=fsync", *options, program,
                           folder, "file"], capture_output=True, text=True, timeout=60)
    print(f"{name}: ended with {done.returncode}, said {done.stdout.strip()!r}")
    for mode, path, words in listing(folder):
        print(f"  {name} left {mode} {path} {words!r}")
later = subprocess.run([program, os.path.join(root, "killed"), "file"], capture_output=True, text=True, timeout=60)
print("a later process in the folder of the killed one:", later.stdout.strip().replace("\n", "; "))
for mode, path, words in listing(os.path.join(root, "killed")):
    print(f"  afterwards {mode} {path} {words!r}")
