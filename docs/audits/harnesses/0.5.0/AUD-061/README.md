# AUD-061 verification harnesses

These read-only harnesses belong to the release-candidate V2 audit of
`2a53fdc847438683c724fe79c25c8b3f0effd321` on `draft-0.5.0`. They cover the whole snapshot and
use locked dependencies and synthetic or public test inputs.

The reviewed commit predates these scripts. Start in the repository root with the
workspace toolchain homes configured, the reviewed commit already checked out, and
the later harness commit available locally. The following Bash commands stage only
the scripts in a fresh directory. They stop on a different HEAD or an existing directory.
Check each script against its Git blob before running it.

```sh
./docs/audits/harnesses/0.5.0/AUD-061/run-main.sh
./docs/audits/harnesses/0.5.0/AUD-061/run-fuzz.sh
./docs/audits/harnesses/0.5.0/AUD-061/run-miri.sh
./docs/audits/harnesses/0.5.0/AUD-061/run-asan.sh
```

`run-main.sh` checks formatting, metadata, Clippy on the host and every target in
`rust-toolchain.toml`, host debug and release tests, special feature and abort tests, WebAssembly
in Node, RustSec advisories, semver compatibility with 0.4.1, the minimum Rust version and the
package. `run-fuzz.sh` builds every fuzz target, runs each for 90 seconds with the pinned nightly,
minimizes a copy of its corpus and checks that the lockfile did not change. `run-miri.sh` runs the
portable checks with Strict Provenance on x86-64, i686 and s390x, and Tree Borrows on x86-64.
`run-asan.sh` runs the all-feature AddressSanitizer suite with the fourteen documented exclusions
of `docs/audits/TARGETS.md`. The scripts write one log and command record per execution under
`docs/audits/AUD-061-evidence/`, preserve failures and exit non-zero if any executed check fails.

Native Windows, macOS, iOS, Android and Linux ARM64 runs require their runners. Assembly inspection
and platform-specific probes are separate commands recorded in the report. Local evidence is
excluded from Git by the repository's existing ignore rule. The report and its JSON companion are
`../../../0.5.0.md` and `../../../json/0.5.0.json`.
