#!/usr/bin/env python3
"""Reconcile the target inventory of TARGETS.md with rust-toolchain.toml and CI workflows.

Usage: check_targets_inventory.py SNAPSHOT OUT_JSON
Derives the union of:
- rust-toolchain.toml [toolchain].targets
- host target triples of GitHub-hosted native runners used by ci.yml (explicit mapping recorded here)
- explicit `--target <triple>` and `target:` values in ci.yml, release.yml, fuzz.yml
- any `.cargo/config.toml` / `.cargo/config` build.target
and checks the 14-triple table of docs/audits/TARGETS.md matches that union (excluding test/config
literals like 'all' that are not Rust target triples). Exits 0 on exact match.
"""
import json
import pathlib
import re
import sys
import tomllib

RUNNER_HOST_TRIPLES = {
    "ubuntu-24.04": "x86_64-unknown-linux-gnu",
    "ubuntu-latest": "x86_64-unknown-linux-gnu",
    "ubuntu-24.04-arm": "aarch64-unknown-linux-gnu",
    "macos-latest": "aarch64-apple-darwin",
    "macos-15-intel": "x86_64-apple-darwin",
    "windows-latest": "x86_64-pc-windows-msvc",
    "windows-11-arm": "aarch64-pc-windows-msvc",
}


def main():
    snap = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])

    tt = tomllib.loads((snap / "rust-toolchain.toml").read_text())
    tt_targets = set(tt["toolchain"]["targets"])

    target_md = (snap / "docs" / "audits" / "TARGETS.md").read_text()
    table_section = target_md.split("## Target matrix", 1)[1].split("## ", 1)[0]
    md_targets = set(re.findall(r"^\| `([a-z0-9_]+(?:-[a-z0-9_]+)+)` \|", table_section, re.M))

    ci_text = (snap / ".github" / "workflows" / "ci.yml").read_text()
    runs_on_labels = set(re.findall(r"^\s+runs-on:\s+([a-zA-Z0-9._-]+)\s*$", ci_text, re.M))
    matrix_os = set(re.findall(r"\bos:\s+(ubuntu-[a-z0-9.-]+|macos-[a-z0-9.-]+|windows-[a-z0-9.-]+)\b", ci_text))
    all_os = runs_on_labels | matrix_os
    unknown_os = sorted(os for os in all_os if os not in RUNNER_HOST_TRIPLES)
    runner_triples = {RUNNER_HOST_TRIPLES[os] for os in all_os if os in RUNNER_HOST_TRIPLES}

    explicit = set()
    for wf in ("ci.yml", "release.yml", "fuzz.yml"):
        text = (snap / ".github" / "workflows" / wf).read_text()
        for m in re.finditer(r"--target(?:\s+|=)([a-z0-9_]+(?:-[a-z0-9_]+)+)", text):
            explicit.add(m.group(1))
        for m in re.finditer(r"^\s+target:\s+([a-z0-9_]+(?:-[a-z0-9_]+)+)\s*$", text, re.M):
            explicit.add(m.group(1))
        for m in re.finditer(r'--target\s+"?\$target"?', text):
            pass
    # ci.yml clippy/doc loop reads targets from rust-toolchain.toml via sed; include tt_targets.
    explicit |= tt_targets

    cargo_cfg_targets = set()
    cfg_files = []
    for cfg_name in (".cargo/config.toml", ".cargo/config"):
        p = snap / cfg_name
        if p.exists():
            cfg_files.append(cfg_name)
            data = tomllib.loads(p.read_text())
            bt = data.get("build", {}).get("target")
            if isinstance(bt, str):
                cargo_cfg_targets.add(bt)
            elif isinstance(bt, list):
                cargo_cfg_targets.update(bt)

    union = (tt_targets | runner_triples | explicit | cargo_cfg_targets) - {"all"}
    missing_from_union = sorted(md_targets - union)
    extra_in_union = sorted(union - md_targets)
    ok = not missing_from_union and not extra_in_union and not unknown_os and len(md_targets) == 14

    result = {
        "ok": ok,
        "rustToolchainTargets": sorted(tt_targets),
        "ciRunnerLabelsSeen": sorted(all_os),
        "ciRunnerHostTriples": sorted(runner_triples),
        "ciExplicitTargets": sorted(explicit - tt_targets),
        "cargoConfigFiles": cfg_files,
        "cargoConfigBuildTargets": sorted(cargo_cfg_targets),
        "unknownRunnerLabels": unknown_os,
        "targetMdTargets": sorted(md_targets),
        "unionCount": len(union),
        "missingFromUnion": missing_from_union,
        "extraInUnion": extra_in_union,
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"target inventory reconciliation: ok={ok} union={len(union)} targetMd={len(md_targets)} missing={missing_from_union} extra={extra_in_union} unknownRunnerLabels={unknown_os}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
