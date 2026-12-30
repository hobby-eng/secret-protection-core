"""Recompute the report's file manifest using Git object bytes, without switching revisions."""
import hashlib
import subprocess

SOURCE = "8aa1c0bfee8de4b1b2e84cb3f464c36140a30dd9"
RECORD = "74d9327319eb5dc17f7c95bc805ccb4308adf0dc"
TREE = "5fb757a61afed0d15f8d4e14740e2950faac0448"
EXPECTED = "591299697f712a00753d540a84d88b7db0ac88a1e3687270535658729e8d67cf"


def git(*args):
    return subprocess.check_output(["git", *args])


def main():
    tree = git("rev-parse", SOURCE + "^{tree}").decode().strip()
    if tree != TREE:
        raise ValueError(tree)
    diff = git("diff", "--name-only", SOURCE, RECORD).decode().splitlines()
    if set(diff) != {"docs/audits/" + name for name in [
        "0.5.0.md", "json/0.5.0.json", "README.md"
    ]}:
        raise ValueError(diff)
    lines = git("ls-tree", "-r", "-z", SOURCE).rstrip(b"\0").split(b"\0")
    manifest = hashlib.sha256()
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as data:
        for row in lines:
            info, path = row.split(b"\t", 1)
            _, kind, oid = info.split()
            data.stdin.write(oid + b"\n")
            data.stdin.flush()
            received, form, size = data.stdout.readline().split()
            if kind != b"blob" or received != oid or form != kind:
                raise ValueError(path)
            payload = data.stdout.read(int(size))
            if len(payload) != int(size) or data.stdout.read(1) != b"\n":
                raise ValueError(path)
            digest = hashlib.sha256(payload).hexdigest().encode()
            manifest.update(digest + b"  " + path + b"\n")
        data.stdin.close()
        if data.wait() != 0:
            raise RuntimeError("Git could not supply the complete inventory")
    print("Git objects", len(lines), "manifest SHA-256", manifest.hexdigest())
    if len(lines) != 552 or manifest.hexdigest() != EXPECTED:
        raise ValueError("Source manifest differs")


if __name__ == "__main__":
    main()
