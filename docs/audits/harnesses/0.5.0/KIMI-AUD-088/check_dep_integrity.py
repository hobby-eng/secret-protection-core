#!/usr/bin/env python3
"""Verify cached .crate archives against Cargo.lock checksums and unpacked sources against tarballs.

Usage: check_dep_integrity.py SNAPSHOT CARGO_HOME OUT_JSON
Checks every registry package entry of the three lockfiles against .crate SHA-256 in cargo cache,
and compares every regular file member of the tar archives of seven security-relevant crates with
the extracted sources in cargo registry/src. Exits 0 only when all checked items match and none is missing.
"""
import hashlib
import json
import pathlib
import sys
import tarfile
import tomllib

CRITICAL = {
    "landlock", "libc", "subtle", "unicode-normalization", "windows-sys", "zeroize", "libfuzzer-sys",
}


def main():
    snap = pathlib.Path(sys.argv[1])
    cargo_home = pathlib.Path(sys.argv[2])
    out_path = pathlib.Path(sys.argv[3])

    caches = list((cargo_home / "registry" / "cache").glob("*")) if (cargo_home / "registry" / "cache").exists() else []
    src_roots = list((cargo_home / "registry" / "src").glob("*")) if (cargo_home / "registry" / "src").exists() else []

    archives_result = {}
    missing = []
    mismatches = []
    for lock_rel in ("Cargo.lock", "fuzz/Cargo.lock", "wasm/Cargo.lock"):
        lock = tomllib.loads((snap / lock_rel).read_text())
        checked = 0
        for pkg in lock.get("package", []):
            csum = pkg.get("checksum")
            if not csum:
                continue  # path/workspace packages have no registry checksum
            fname = f"{pkg['name']}-{pkg['version']}.crate"
            found = None
            for cdir in caches:
                cand = cdir / fname
                if cand.is_file():
                    found = cand
                    break
            if found is None:
                missing.append(f"{lock_rel}:{fname}")
                continue
            digest = hashlib.sha256(found.read_bytes()).hexdigest()
            checked += 1
            if digest != csum:
                mismatches.append(f"{lock_rel}:{fname} lock={csum} file={digest}")
        archives_result[lock_rel] = {"archivesChecked": checked}

    unpacked = {}
    unpacked_bad = []
    for crate_dir in [d for r in src_roots for d in r.iterdir() if d.is_dir()]:
        if crate_dir.name.split("-")[0] not in CRITICAL and "-".join(crate_dir.name.split("-")[:-1]) not in CRITICAL:
            continue
        name_ver = crate_dir.name
        pkg_name = "-".join(name_ver.split("-")[:-1])
        if pkg_name not in CRITICAL:
            continue
        crate_file = None
        for cdir in caches:
            cand = cdir / f"{name_ver}.crate"
            if cand.is_file():
                crate_file = cand
                break
        if crate_file is None:
            unpacked_bad.append(f"no tarball for {name_ver}")
            continue
        compared = 0
        bad_files = []
        with tarfile.open(crate_file, "r:gz") as tf:
            prefix = name_ver + "/"
            for member in tf.getmembers():
                if not member.isfile() or not member.name.startswith(prefix):
                    continue
                rel = member.name[len(prefix):]
                local = crate_dir / rel
                if not local.is_file():
                    bad_files.append(f"missing:{rel}")
                    continue
                tar_bytes = tf.extractfile(member).read()
                if local.read_bytes() != tar_bytes:
                    bad_files.append(f"diff:{rel}")
                compared += 1
        unpacked[name_ver] = {"comparedFiles": compared, "mismatches": bad_files}
        if bad_files or compared == 0:
            unpacked_bad.append(f"{name_ver}: {bad_files}")

    ok = not missing and not mismatches and not unpacked_bad and len(unpacked) >= len(CRITICAL)
    result = {
        "allMatched": ok,
        "archivesVsLockfiles": archives_result,
        "missingArchives": missing,
        "checksumMismatches": mismatches,
        "unpackedVsArchives": unpacked,
        "unpackedIssues": unpacked_bad,
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"dependency integrity: allMatched={ok} archiveCounts={[v['archivesChecked'] for v in archives_result.values()]} unpackedCrates={len(unpacked)} missing={len(missing)} mismatches={len(mismatches)} unpackedIssues={len(unpacked_bad)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
