# AUD-045 harnesses

These read-only harnesses belong to the ordinary V2 audit of
`496095606e0bfdc63bee58294b24b17982407a67` on `draft/0.4.0`. They use the repository's locked
dependencies and synthetic or public test inputs. They do not inspect `draft/neg-aud043`.

Run from the repository root after setting the workspace toolchain homes named in `AGENTS.md`:

```sh
./docs/audits/harnesses/0.4.0/AUD-045/run-main.sh
```

The script runs formatting, dependency checks, the debug and release test suites, feature tests,
and the abort consumer. It writes ignored logs under `docs/audits/AUD-045-evidence/` and exits
non-zero on a failed command. The audit's fuzz build and Miri matrix require separate resource
admission and are recorded in the report with their exact commands and outcomes.

The reviewed snapshot is the commit named above. The report and its JSON companion are
`../../../0.4.0.md` and `../../../json/0.4.0.json`. Local evidence is excluded from Git by the repository's
existing ignore rule.
