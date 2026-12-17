# AUD-045 harnesses

These read-only harnesses belong to the ordinary V2 audit of
`496095606e0bfdc63bee58294b24b17982407a67` on `draft/0.4.0`. They use the repository's locked
dependencies and synthetic or public test inputs. They do not inspect `draft/neg-aud043`.

The reviewed commit predates these scripts. Start in the repository root with the
workspace toolchain homes configured, the reviewed commit already checked out, and
the later harness commit available locally. The following Bash commands stage only
the scripts in a fresh directory. They stop on a different HEAD or an existing directory.
Check each script against its Git blob before running it.

```bash
set -euo pipefail
test "$(git rev-parse HEAD)" = 496095606e0bfdc63bee58294b24b17982407a67
source_commit=3c64399b9166143c89435e8f55dd7209d1808929
dir=docs/audits/harnesses/0.4.0/AUD-045
mkdir -p "$(dirname "$dir")"
mkdir "$dir"
for file in run-main.sh; do
  git show "$source_commit:$dir/$file" > "$dir/$file"
  test "$(git hash-object "$dir/$file")" = "$(git rev-parse "$source_commit:$dir/$file")"
done
bash "$dir/run-main.sh"
```

The script runs formatting, dependency checks, the debug and release test suites, feature tests,
and the abort consumer. It writes ignored logs under `docs/audits/AUD-045-evidence/` and exits
non-zero on a failed command. The audit's fuzz build and Miri matrix require separate resource
admission and are recorded in the report with their exact commands and outcomes.

The reviewed snapshot is the commit named above. The report and its JSON companion are
`../../../0.4.0.md` and `../../../json/0.4.0.json`. Local evidence is excluded from Git by the repository's
existing ignore rule.
