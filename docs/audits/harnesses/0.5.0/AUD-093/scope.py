"""Describe which functional workstream covers each active file and declaration."""
from collections import Counter
import json
import os
from pathlib import Path

out = Path(os.environ["E"])


def read(name):
    return json.loads((out / f"{name}.json").read_text())


def area(path):
    p = path.removesuffix(".rs")
    if p.startswith("src/"):
        name = p.removeprefix("src/")
        if name.startswith(("files", "os/files")) or name in (
            "os/windows/place", "os/windows/folder", "protect/folder", "protect/windows_folder",
            "os/apple/acl", "os/unix/test_support",
        ):
            return "save"
        if name.startswith(("input", "os/unix/screen")) or name in (
            "display", "screen", "signals", "session", "terminal_filter", "os/unix/terminal",
            "os/unix/signals", "os/unix/input", "os/unix/wide", "os/unix/front",
            "os/windows/session", "os/windows/input", "os/windows/signals", "os/windows/console",
        ):
            return "interaction"
        if name.startswith("protect") or name in (
            "lib", "memory", "nfkd", "compare", "fault_injection", "stack", "swap", "os",
            "os/allocator", "os/typed", "os/kept", "os/registers", "os/word", "os/wasm",
            "os/windows/memory", "os/windows/swap", "os/windows/registry", "os/windows/threads",
            "os/linux/stack", "os/unix/stack", "os/linux/mappings",
        ):
            return "value"
        if name == "fuzzing":
            return "auxiliary"
        return "process"
    if p.startswith("tests/"):
        name = p.removeprefix("tests/")
        if name in ("api_description", "support/run"):
            return "inventory"
        if name.startswith("secret_memory"):
            return "value"
        if name in ("drive_taken_out", "network_folder", "open_volume", "support/saves",
                    "isolation/folders", "isolation/windows/folders"):
            return "save"
        if name in ("isolation/" + k for k in ("aborting", "console", "screen", "terminal",
                    "whole_input", "streams", "suspending", "background", "leaving", "stopping",
                    "giving_way")) or name == "support/typed_line":
            return "interaction"
        return "process"
    return "auxiliary" if p.startswith(("wasm/", "fuzz/", "examples/")) else "inventory"


records = read("file-map")
catalogue = read("operations")
old = read("paths")
assert set(records) == {p for p in old if not p.startswith("docs/audits/")}
for name, info in records.items():
    info["scope"] = area(name)
    info["operations"] = [row["owner"] + "::" + row["operation"] for row in catalogue
                          if any(pos["path"] == name for pos in row["source"])]
    assert info["declarations"] == len(info["operations"])
    assert info["sha256"] == old[name]["sha256"]
    assert info["baseMatch"] == old[name]["identical"]
    flags = read("conditions")[name] if name.endswith(".rs") else None
    if flags:
        info["lines"] = flags["lines"]
        info["testMarkers"] = flags["tests"]
for label, count in Counter(v["scope"] for v in records.values()).items():
    group = [v for v in records.values() if v["scope"] == label]
    print(label, count, "same", sum(v["baseMatch"] for v in group),
          "declarations", sum(v["declarations"] for v in group),
          "Rust lines", sum(v.get("lines", 0) for v in group))
print("Ordinary and special-build signatures by availability")
print(Counter((x["owner"] == "fuzzing", x["platforms"]) for x in catalogue))
assert sum(v["declarations"] for v in records.values()) == 297
assert sum(v.get("testMarkers", 0) for v in records.values()) == 509
(out / "scope.json").write_text(json.dumps(records, indent=2) + "\n")
