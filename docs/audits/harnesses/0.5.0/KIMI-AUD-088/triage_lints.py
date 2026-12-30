#!/usr/bin/env python3
"""Aggregate non-enforced Clippy/rustc lints-beyond logs into counts and file/lint triage lists.

Usage: triage_lints.py EVIDENCE_DIR OUT_JSON
Exits 0 when all four expected logs exist and parse; the audit triages individual warnings in the report.
"""
import collections
import json
import pathlib
import re
import sys

EXPECTED = [
    "lints-beyond-x86_64-unknown-linux-gnu",
    "lints-beyond-x86_64-pc-windows-msvc",
    "lints-beyond-aarch64-apple-darwin",
    "lints-beyond-i686-unknown-linux-gnu",
]
LINTS_OF_INTEREST = {
    "clippy::arithmetic_side_effects",
    "clippy::cast_possible_truncation",
    "clippy::cast_sign_loss",
    "clippy::cast_possible_wrap",
    "clippy::indexing_slicing",
    "clippy::string_slice",
    "clippy::mem_forget",
    "clippy::multiple_unsafe_ops_per_block",
    "unsafe_op_in_unsafe_fn",
}


def main():
    ev = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])
    per_target = {}
    locations = collections.defaultdict(set)
    missing = []
    for name in EXPECTED:
        p = ev / f"{name}.log"
        if not p.exists():
            missing.append(p.name)
            continue
        text = p.read_text(errors="replace")
        counts = collections.Counter()
        for block in re.split(r"\n(?=warning: )", text):
            if not block.startswith("warning: ") or block.startswith("warning: `secret-protection-core`") or "generated " in block.splitlines()[0] and " warnings" in block.splitlines()[0]:
                continue
            m = re.search(r"#([a-z0-9_]+)\s*$", block, re.M)
            if m:
                lint = m.group(1)
                if lint != "unsafe_op_in_unsafe_fn":
                    lint = "clippy::" + lint
            else:
                n = re.search(r"requested on the command line with `-[WD] ([^`]+)`", block)
                lint = n.group(1).replace("-", "_") if n else "other"
                if lint.startswith("clippy_"):
                    lint = "clippy::" + lint[len("clippy_"):]
            loc_m = re.search(r"^\s*--> (\S+:\d+:\d+)", block, re.M)
            loc = loc_m.group(1) if loc_m else "<no-location>"
            counts[lint] += 1
            locations[lint].add(loc)
        summary_line = re.findall(r"generated (\d+) warnings", text)
        per_target[name] = {
            "cargoReportedWarnings": int(summary_line[-1]) if summary_line else None,
            "byLint": dict(counts.most_common()),
        }

    unique_by_lint = {k: sorted(v) for k, v in locations.items()}
    mem_forget = unique_by_lint.get("clippy::mem_forget", [])
    unsafe_op_locations = unique_by_lint.get("unsafe_op_in_unsafe_fn", [])
    result = {
        "missingLogs": missing,
        "lintsOfInterestPresent": sorted(k for k in LINTS_OF_INTEREST if k in locations or any(
            k.split("::")[-1] in t["byLint"] for t in per_target.values()
        )),
        "perTarget": per_target,
        "uniqueLocationsCountByLint": {k: len(v) for k, v in sorted(unique_by_lint.items())},
        "memForgetLocations": mem_forget,
        "unsafeOpInUnsafeFnLocations": unsafe_op_locations,
        "locsByLint": {k: v for k, v in unique_by_lint.items() if k in LINTS_OF_INTEREST or k == "other"},
    }
    out_path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"lints-beyond triage: missing={len(missing)} targets={len(per_target)}")
    for name, info in per_target.items():
        print(f"  {name}: reported={info['cargoReportedWarnings']} byLint={info['byLint']}")
    print(f"  unique locations per lint: {result['uniqueLocationsCountByLint']}")
    print(f"  mem_forget locations: {len(mem_forget)}; unsafe_op_in_unsafe_fn locations: {len(unsafe_op_locations)}")
    return 0 if not missing and len(per_target) == 4 else 1


if __name__ == "__main__":
    sys.exit(main())
