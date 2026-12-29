"""Compare platform rows with rustdoc's public output, excluding the hidden reader build."""
from pathlib import Path
import re
import sys


def wanted(platform):
    guide = Path("docs/API.md").read_text()
    calls = guide.split("## Call signatures\n")[1].split("## Standard trait methods")[0]
    expected = {}
    for line in calls.splitlines():
        if line.startswith("### "):
            owner = line[4:].split(" calls")[0].strip(chr(96)).split("<", 1)[0]
        if not line.startswith("| " + chr(96) + "pub ") or owner == "fuzzing":
            continue
        signature = line.split(chr(96))[1]
        name = re.search(r"fn (\w+)", signature)[1]
        region = line.split("|")[-2].strip()
        applies = {
            "All": True,
            "Unix and Windows": platform != "wasm",
            "Android, Linux": platform in ("android", "linux"),
            "Linux": platform == "linux",
        }[region]
        key = (owner, name)
        if key in expected:
            raise ValueError(key)
        expected[key] = applies
    if len(expected) != 266:
        raise ValueError(f"Unexpected number of declarations: {len(expected)}")
    return expected


def visible(root):
    if not (root / "index.html").is_file():
        raise ValueError(root)
    public = {("Crate root", file.name.split(".")[1]) for file in root.glob("fn.*.html")}
    for file in (root / "fault_injection").glob("fn.*.html"):
        public.add(("fault_injection", file.name.split(".")[1]))
    for kind in ("struct", "enum"):
        for file in root.glob(kind + ".*.html"):
            html = file.read_text()
            owner = file.name.split(".")[1]
            for method in re.findall(r'id="method\.(\w+)"', html):
                public.add((owner, method))
    return public


def main():
    platform, directory = sys.argv[1:]
    guide = wanted(platform)
    public = visible(Path(directory) / "secret_protection_core")
    differences = [key for key, yes in guide.items() if (key in public) != yes]
    for key in differences:
        print(key, "documented", guide[key], "found", key in public)
    print(platform, "present", sum(guide.values()), "absent", len(guide) - sum(guide.values()),
          "differences", len(differences))
    if differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
