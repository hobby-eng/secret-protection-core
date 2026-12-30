"""Builds the standalone KIMI Markdown/JSON records of KIMI-AUD-085 (AUD-085) from local evidence.

Usage: python3 build_report.py
Paths come from this file's location: REPO is the secret-protection-core checkout and EVIDENCE is
its local, git-ignored docs/audits/KIMI-AUD-085-evidence folder. Uses the Python standard library.
"""
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[5]
WS = REPO.parent
EV = REPO / "docs/audits/KIMI-AUD-085-evidence"
MD_OUT = REPO / "docs/audits/KIMI-0.5.0-aud085.md"
JSON_OUT = REPO / "docs/audits/json/KIMI-0.5.0-aud085.json"

B = "8ef52aa1d7fef64f19c374b7750620205991fa0c"
TREE = "255bba729ed6d4648359b57db30e5868cb4904de"
TAG_COMMIT = "af9e0ff975ef77ed27289a7ed5a8be26241ce498"
FINGERPRINT = "35bd601ea04d77268c1dd0114db89b01cc0241bc87ca59d0e013e516a00c4ee7"
LOCAL_TAG = "(local, uncommitted evidence in `docs/audits/KIMI-AUD-085-evidence/`)"

plan = json.loads((EV / "plan.json").read_text())
targets = json.loads((EV / "targets.json").read_text())
receipts_data = json.loads((EV / "receipts-summary.json").read_text())
receipts = {r["name"]: r for r in receipts_data["receipts"]}
ci_steps = json.loads((EV / "ci-step-summary.json").read_text())
proc_hashes = json.loads((EV / "procedure-hashes.json").read_text())
proc_extra = json.loads((EV / "procedure-extra-hashes.json").read_text())
procedure_hashes = dict(proc_hashes)
procedure_hashes["FULL_AUDIT_GUIDE_V3.md"] = proc_extra["FULL_AUDIT_GUIDE_V3.md"]
prior_fixed = json.loads((EV / "prior-fixed-unverified.json").read_text())
dep_integrity = json.loads((EV / "dependency-source-integrity.json").read_text())
core15 = json.loads((EV / "core15-lines.json").read_text())

completion_date = "2026-12-25"
completion_ts = "2026-12-25T20:58:12Z"

FINDINGS = [
    {
        "id": "AUD-085-API001",
        "category": "API",
        "kind": "finding",
        "title": "On Windows private files, private folders and WritableFolder names ending in a dot or space can be created under another name",
        "severity": "medium",
        "status": "open",
        "releaseBlocking": True,
        "releaseBlockingReason": "Supported Windows public API can create a file or folder at a path other than the caller's `path` (or report `AlreadyExists` for a name that is free at `path`), breaking the path-identity contract that callers rely on when storing secrets; fix and native Windows regression needed.",
        "affectedTargets": "Windows (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-pc-windows-gnu`), `#[cfg(windows)]` only",
        "evidence": f"Snapshot `{B}` (reviewed tree unchanged after run). `src/os/windows/place.rs:755-768` (`plain_path` refuses only `device_name` and `:`; `plain` at `place.rs:599-609` refuses trailing dot/space, but `plain_path` does not call `plain`). `src/os/windows/folder.rs:52` sets `LONG_PATH = 248`; `wide_path` at `folder.rs:55-75` uses a verbatim `\\\\?\\` path only when the absolute path has at least 247 UTF-16 units, and otherwise returns an ordinary non-verbatim path. `private_folder` (`folder.rs:264-267`) and `create_private_file` (`folder.rs:289-297`, called by `private_file` at `folder.rs:283` and `src/files.rs:277-278`) call `plain_path(path)?` and then pass `wide_path(path)` to `CreateDirectoryW`/`CreateFileW`. `Folder::create` (`folder.rs:83-106`, called by `WritableFolder::create` at `src/protect/windows_folder.rs:26-28`) does not call `plain_path` at all and stores `path: path.to_owned()` in `hold` (`folder.rs:146-151`, returned by `path()` at `folder.rs:154-156`). The crate's own invariant is stated at `place.rs:595-598` ('An ordinary path loses those, while the `\\\\?\\` path a save works in keeps them') and `docs/TECHNICAL.md:199` justifies not refusing dot/space for `new_private_*` because that path keeps them, which is false below 247 units. Prior sibling `AUD-074-API001` fixed save targets (`SaveOptions`) through `plain` and did not cover these entry points (not a duplicate). Verification state: confirmed by source trace and Win32 path semantics cited by the crate itself; native Windows runtime regression was not run before the audit stopped. Local evidence references are uncommitted.",
        "reproduction": "On Windows, in a directory whose canonical absolute path is shorter than 247 UTF-16 units (for example `C:\\spc-test`), create an existing file `C:\\spc-test\\backup` with another tool (or leave `backup` absent for case B), then call: A) `new_private_file(Path::new(r\"C:\\spc-test\\backup.\"))` or `new_private_folder(Path::new(r\"C:\\spc-test\\backup.\"))`; B) `WritableFolder::create(Path::new(r\"C:\\spc-test\\dir.\"))` (where `dir` does not exist) and read `folder.path()`. Use an ordinary relative/short path so `wide_path` stays non-verbatim. Native Windows execution of these exact calls is the remaining required probe.",
        "expected": "`new_private_file` makes a new file at `path` and answers `AlreadyExists` only where something is at that `path` (`src/files.rs:264-278`, rustdoc 'A new file at `path`' and `AlreadyExists where something is there`); `new_private_folder` makes a new folder at `path` (`src/files.rs:281-285`); `WritableFolder::create` makes a folder at `path` (`src/protect/windows_folder.rs:20-28`). A name ending in a dot or space must either be created verbatim at that exact name or refused with `InvalidInput` before anything is made, never silently shortened.",
        "observed": "By code path: for `path` ending in `.` or ` ` whose absolute UTF-16 length is below 247 units, `wide_path` returns a non-verbatim path; `CreateFileW`/`CreateDirectoryW` strip trailing dots and spaces from the last component. Case A with `backup` absent: creates `...\\backup` (not `...\\backup.`) and returns `Ok`. With `backup` present: returns `AlreadyExists` though `...\\backup.` is free on NTFS. `new_private_folder` then opens `name` non-verbatim and passes `is_made`, so it returns `Ok(())` for a folder actually named `backup`. `Folder::create` stores and returns `path()` ending in `dir.` even though the created directory is named `dir` without the dot (the unit test `a_folder_keeps_its_path_as_it_was_given` at `folder.rs:950-962` asserts `path()` equals the input string for trailing `\\.`, which also holds for the shortened name).",
        "impact": "A caller asking for a secret file or folder at `path` can write it at a different filesystem name than reported, or have its later verbatim open/find miss it, and `AlreadyExists` can be reported for a name that is in fact free. No cross-user privilege bypass is claimed: on NTFS ACL checks still run on the folder actually opened, and `new_private_file` verifies the ACL of its handle.",
        "recommendedFix": "Make `plain_path` refuse `Component::Normal(name)` components ending in `.` or ` ` (share `plain` rather than duplicating its rule: `plain_path` can call `plain(name)` for every `Normal` component, mapping `InvalidInput` with the path message or returning it directly), and call `plain_path(path)?` at the start of `Folder::create` as well (`src/os/windows/folder.rs:83`). Alternatively convert `wide_path` to verbatim `\\\\?\\` form for all local/UNC paths, but refusal matches `AUD-074-API001` and `plain`'s stated rule with smaller change surface. Update `docs/API.md` and `docs/TECHNICAL.md:199` so `new_private_file`, `new_private_folder` and `WritableFolder::create` all name the dot/space refusal consistently.",
        "requiredVerification": "Add Windows unit tests alongside `a_name_windows_would_shorten_is_refused` and `a_folder_keeps_its_path_as_it_was_given`: short paths (absolute length < 247) ending in `.`, ` ` and `txt. ` for `new_private_file`, `new_private_folder` and `WritableFolder::create` must fail with `InvalidInput` and create zero entries (even when the shortened name already exists on NTFS); paths near the 247-unit boundary must behave identically. Run `cargo test --locked --all-features` on native `x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu` in CI on the fix commit.",
    },
    {
        "id": "AUD-085-FUN001",
        "category": "FUN",
        "kind": "finding",
        "title": "On Windows console_unit treats a 0-byte successful read as Interrupted from stale last error, hanging or misreporting end of input",
        "severity": "medium",
        "status": "open",
        "releaseBlocking": True,
        "releaseBlockingReason": "Windows console input can loop indefinitely or return `Interrupted` instead of end of input after a prior aborted console read, breaking the documented `LineEnd::EndOfInput` contract on a core hidden/standard input path; fix and native Windows verification needed.",
        "affectedTargets": "Windows (`#[cfg(windows)]`): `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-pc-windows-gnu`",
        "evidence": f"Snapshot `{B}`. `src/os/windows/console.rs:755-768` (`console_unit`) calls `ReadConsoleW` at `console.rs:758-759` without resetting thread last error (`SetLastError(0)`) beforehand. When `done != 0` (success) and `read == 0`, `console.rs:765` tests `GetLastError() == ERROR_OPERATION_ABORTED` under a SAFETY comment claiming 'which ReadConsoleW set' — Win32 preserves the thread's prior last-error value on success returns that do not explicitly set it. `done == 0` at `console.rs:760-761` returns `io::Error::last_os_error()`, which reads last error without clearing it, so an earlier Ctrl+C/Ctrl+Break aborted read on the same thread leaves `ERROR_OPERATION_ABORTED` (995) set. Both callers loop on `ErrorKind::Interrupted`: `HiddenInput` path at `console.rs:371-391` (loops whenever `!(first && interruptible)`, with `first` still `true` because `first = false` only runs in the non-`Interrupted` arm at line 387) and the console `next_char` loop at `src/os/windows/input.rs:198-218` (on `Interrupted` sleeps `LOOK` for `LOOKS_AFTER_BREAK` passes and repeats the outer `loop` whenever `stopped()` stays false). Contracts: `docs/API.md:873` states `read_hidden_line` returns `LineEnd::EndOfInput` at the end of the input and `LineEnd::Cancelled` at Ctrl+C, and `docs/API.md:899` states Ctrl+D or Ctrl+Z on an empty line ends the input with `LineEnd::EndOfInput`. Verification state: confirmed by code trace against the Win32 GetLastError contract; native Windows reproduction not executed before stop.",
        "reproduction": "On native Windows in a console process using the public hidden/standard input APIs: 1) on the calling thread cause a console `ReadConsoleW` failure with `GetLastError() == ERROR_OPERATION_ABORTED` (for example a Ctrl+C/Ctrl+Break aborting a processed-input console read whose error is caught by the caller) so thread last error is 995, and return to a loop where `interruptible` is false or `stopped()` is false; 2) next cause `ReadConsoleW` to complete with `done != 0` and `read == 0` (end of console input / 0-byte completion, the case line 765 is written for). Observe `console_unit` return `Err(Interrupted)` on every call instead of `Ok(false)`. Exact native Windows trace to be captured on a Windows runner.",
        "expected": "`console_unit` returns `Ok(false)` ('false when it gave none', rustdoc `console.rs:753`) when `ReadConsoleW` completes without giving a unit and the completion was not an aborted read, so the public reader reaches end of input (`LineEnd::EndOfInput` per `docs/API.md:873,899`). `GetLastError()` is consulted only when the Win32 call failed (`done == 0`) or after `SetLastError(0)` established a known baseline.",
        "observed": "`console_unit` returns `Err(io::ErrorKind::Interrupted)` whenever the thread's leftover last error happens to be `ERROR_OPERATION_ABORTED` and `read == 0`, regardless of whether this `ReadConsoleW` call was aborted. In `console.rs` with `interruptible == false` and in `input.rs` while `stopped()` stays false, the retry loops call `console_unit` again, receive `Interrupted` again from the unchanged stale last error and loop indefinitely instead of terminating on EOF.",
        "impact": "A Windows program reading secrets with `read_hidden_line` or the console input source can hang indefinitely at end of input (or report `Interrupted` rather than `EndOfInput`), leaving the terminal mode switch active until restore and breaking prompt loops that expect a clean EOF exit. The mode restore guards (`HiddenInput` Drop/abort restore) still run on unwind, so this is an availability/correctness defect rather than a demonstrated secret leak.",
        "recommendedFix": "In `console_unit` (`src/os/windows/console.rs:755-768`) clear last error immediately before `ReadConsoleW`: `unsafe { SetLastError(0) };` right before the call (with a SAFETY comment), keeping the `done == 0` branch on `io::Error::last_os_error()` and checking `GetLastError() == ERROR_OPERATION_ABORTED` only after `SetLastError(0)` established the baseline (or use `io::Error::last_os_error()` and inspect its raw OS error on the aborted completion if Windows documents one). Also bound the `LOOKS_AFTER_BREAK` retry loop in `src/os/windows/input.rs:200-218` so a repeating `Interrupted` cannot loop forever once `stopped()` stays false after the bounded grace.",
        "requiredVerification": "Add a Windows console test (child role on a real console handle) that: first induces a `ReadConsoleW` `ERROR_OPERATION_ABORTED` failure on the thread (or directly `SetLastError(ERROR_OPERATION_ABORTED)` before the unit under test in a fault-injection test), then supplies a 0-byte EOF completion and asserts `Ok(false)`/`LineEnd::EndOfInput` within a bounded deadline rather than `Interrupted`/hang. Run native Windows MSVC and GNU CI jobs on the fix commit.",
    },
    {
        "id": "AUD-085-FUN002",
        "category": "FUN",
        "kind": "finding",
        "title": "On Windows page_files strips size-like suffixes from ExistingPageFiles names that have no sizes",
        "severity": "low",
        "status": "open",
        "releaseBlocking": False,
        "releaseBlockingReason": "Low finding with bounded impact: only pagefile paths ending in a space and up to two digit groups get a wrong path string in `unencrypted_swap`/`SwapState::Unencrypted`; the Safe/Off/Unencrypted classification itself is unaffected.",
        "affectedTargets": "Windows only (`src/os/windows/swap.rs`); parser also built on non-Windows for tests and fuzzing (`#[cfg(any(windows, test, fuzzing))]` in `src/swap.rs:166`)",
        "evidence": f"Snapshot `{B}`. `src/os/windows/swap.rs:32-40` reads `text_list(\"ExistingPageFiles\")?` first (falling back to `PagingFiles` only when `ExistingPageFiles` is absent) and passes whichever string list it got to `crate::swap::page_files(&named)`. `src/swap.rs:162-165` documents the formats: `ExistingPageFiles` names each page file without sizes (`\\\\??\\\\C:\\\\pagefile.sys`), while `PagingFiles` appends sizes (`C:\\\\pagefile.sys 0 0`). Yet `page_files` (`src/swap.rs:167-189`, stripping loop at `175-185`) cuts up to two trailing space+digits groups from EVERY string regardless of source value. `unencrypted_swap()` publicly returns `Result<Vec<PathBuf>, SwapError>` (`docs/API.md:1358`) and feeds `SwapState::Unencrypted(areas)` (`docs/API.md:580`). `fuzz/fuzz_targets/page_files.rs:16-25` checks only the same shared stripping rule on arbitrary multi-strings without distinguishing which registry value is modeled, so its oracle encodes the same assumption and cannot flag this input class (CORE-28). Unit test `swap.rs:1698` (`E:\\\\x 12` -> `E:\\\\x`) likewise pins suffix stripping without identifying the registry value. Confirmed by source reading; runtime on Windows not run.",
        "reproduction": "On Windows (or in a unit test calling `page_files` on an `ExistingPageFiles` REG_MULTI_SZ): set a custom pagefile path whose filename ends in a space followed by digits (for example `D:\\swap 2` or `C:\\page 10`) in `PagingFiles`, let Windows create and list it in `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\ExistingPageFiles` (strings there have no size columns, e.g. `\\??\\D:\\swap 2`), and call `unencrypted_swap()`. Parser-level deterministic check: `page_files` on the UTF-16 units of `\\??\\D:\\swap 2\\0\\0` returns `[D:\\swap]` instead of `[D:\\swap 2]`.",
        "expected": "Every string of `ExistingPageFiles` is a complete object path (with optional `\\??\\` prefix removed per `src/swap.rs:163`) with its filename intact; only `PagingFiles` entries carry size columns to strip.",
        "observed": "`page_files` treats the trailing ` 2` of `\\??\\D:\\swap 2` as a size column and removes it, returning `D:\\swap` (or also cutting a second trailing numeric word if present).",
        "impact": "When a non-default pagefile name ends in space+digits, `unencrypted_swap()` and `SwapState::Unencrypted` report a path that is not the pagefile path. Impact is limited to the reported list: `page_file_state` computes `Off`/`Safe`/`Unencrypted` from list emptiness and the encryption/unchanged checks, not from opening these paths (`swap.rs:1605-1627` tests and `src/os/windows/swap.rs:32-42`).",
        "recommendedFix": "Separate the two formats in `page_files` (or add a `sizes_follow: bool` parameter passed by the caller): for `ExistingPageFiles` strip only the leading `\\??\\` prefix and keep the entire remaining string; for `PagingFiles` (the fallback at `src/os/windows/swap.rs:35`) strip the two trailing size fields. Pass the value kind from `src/os/windows/swap.rs:32-36` rather than guessing by suffix.",
        "requiredVerification": "Unit tests covering `ExistingPageFiles` strings ending in ` 2`, ` 0 0`, spaces in directories (`D:\\my files 2\\pagefile.sys`) and `?:` paths, verifying names are preserved byte-for-byte after `\\??\\`; a separate test for `PagingFiles` verifying `C:\\pagefile.sys 0 0` still strips sizes. Update `fuzz/fuzz_targets/page_files.rs` (and `src/fuzzing.rs:218` wrapper) to fuzz the `ExistingPageFiles` mode against a literal/reference rule that preserves every non-prefix unit, plus a `PagingFiles` mode with the two-size model, and run the target under CI fuzz budget on the fix commit.",
    },
    {
        "id": "AUD-085-DOC001",
        "category": "DOC",
        "kind": "finding",
        "title": "TARGETS.md claims mappings fuzzes user-chosen paths of any bytes, but the target skips every input containing LF",
        "severity": "low",
        "status": "open",
        "releaseBlocking": False,
        "releaseBlockingReason": "Low documentation/target-description mismatch; V2 treats a TARGETS.md mismatch as a DOC finding and Low findings do not block release unless a reason is given.",
        "affectedTargets": "Fuzz target `mappings` (`fuzz/Cargo.toml`); description in `docs/audits/TARGETS.md` (all hosts running the fuzz workspace on x86_64 Linux).",
        "evidence": f"Snapshot `{B}`. `docs/audits/TARGETS.md:79` describes `mappings` as 'Linux maps and smaps headers, and smaps whole as the census reads it, with user-chosen paths of any bytes', and the target doc comment `fuzz/fuzz_targets/mappings.rs:1-2` repeats 'a known shared mapping with a user-chosen path of any bytes'. In code `fuzz/fuzz_targets/mappings.rs:14` executes `if input.contains(&b'\\n') {{ return; }}` before the only asserted block (`mappings.rs:16-25`, which checks geometry, `unwrap()` and exact lossy path round-trip). The earlier calls at `mappings.rs:8-12` (`black_box(mapping_header(input))`, `black_box(shared_mappings(input))`, `black_box(mapping_header(&stack))`) have no property assertions (panic-freedom only). Per `FULL_AUDIT_GUIDE_V2.md` section 17 (line 515), a mismatch between `TARGETS.md` and the sources/workflows is a DOC finding. Related earlier register items `AUD-063-BLD005` (adding `mappings` target) and `AUD-069-BLD001` (raw non-UTF8 bytes reaching shared reader) are different defects and do not cover the LF exclusion. Not verified by a fuzz run in this audit (0 targets executed before stop).",
        "reproduction": "Read `docs/audits/TARGETS.md:79` and `fuzz/fuzz_targets/mappings.rs:8-25` at commit `8ef52aa`. Alternatively run `cargo +nightly-2026-12-19 fuzz run --fuzz-dir fuzz --target x86_64-unknown-linux-gnu mappings -- -runs=0` with a seed file containing `b\"/path/with\\nnewline\"` and instrument or inspect: line 14 returns before lines 16-25 for every input containing LF.",
        "expected": "Either `TARGETS.md` and the target doc state accurately that the constructed path check covers bytes excluding LF (and why LF is excluded, e.g. record-separator semantics), or the target checks path handling for LF-containing inputs too (for example through the kernel's octal path-escape convention).",
        "observed": "`TARGETS.md` promises user-chosen paths of any bytes without naming the LF exclusion, while line 14 unconditionally returns on inputs containing LF and the property assertions run only on LF-free inputs.",
        "impact": "Audit and fuzz-coverage accounting overstates what `mappings` checks on path bytes; readers relying on `TARGETS.md` believe LF-containing path names were asserted when they were not. This finding does not claim a production `shared_mappings` defect on newline-containing names — none was established here.",
        "recommendedFix": "Narrow `docs/audits/TARGETS.md:79` and `fuzz/fuzz_targets/mappings.rs:1-2` to name the exact asserted domain ('constructed paths containing any bytes except LF', with a reason if LF cannot appear unescaped in one smaps record), and optionally add a separate explicit case for how LF bytes or kernel-escaped `\\012` sequences are treated so the boundary is intentional and asserted.",
        "requiredVerification": "Re-run the documentation/target reconciliation check in `TARGETS.md` against `fuzz/fuzz_targets/mappings.rs`; confirm every byte class named in `TARGETS.md` reaches the assertion block by a unit test invoking `fuzzing` helper logic with LF-containing inputs (asserting the intended behavior or intended skip).",
    },
    {
        "id": "AUD-085-DOC002",
        "category": "DOC",
        "kind": "finding",
        "title": "TARGETS.md says CI puts device-mapper's error target in a taken-out drive's place, but ci.yml uses wipe_table",
        "severity": "low",
        "status": "open",
        "releaseBlocking": False,
        "releaseBlockingReason": "Low TARGETS.md/CI description mismatch; volume-removal tests themselves passed on CI on this commit.",
        "affectedTargets": "CI job `checks` on `ubuntu-24.04` (`.github/workflows/ci.yml`) and `docs/audits/TARGETS.md` description of `drive_taken_out`.",
        "evidence": f"Snapshot `{B}`. `docs/audits/TARGETS.md:44` states: 'CI runs it on FAT32 on Linux, with the device-mapper's `error` target in the drive's place, once with the volume still in the system's memory and once without'. In `.github/workflows/ci.yml:181` the `goes` script instead runs `sudo dmsetup wipe_table drive` (and `ci.yml:196` creates the linear table `0 $((64 * 2048)) linear $device 0`); no command loads the `error` target. An empty wiped table and the `error` target both fail I/O so `drive_taken_out` can pass, and CI run `51842304652` job `checks` (`160275653454`) on exact commit `{B}` indeed passed `Take a FAT32 volume away during saves` (`2` libtest blocks, `2` passed, `0` failed, `0` ignored). V2 section 17 (`FULL_AUDIT_GUIDE_V2.md:515`) classifies a `TARGETS.md` mismatch with workflows as a DOC finding.",
        "reproduction": "Compare `docs/audits/TARGETS.md:44` with `.github/workflows/ci.yml:177-209` (line 181 `sudo dmsetup wipe_table drive`) at commit `8ef52aa`, or read `dmsetup table drive` in the CI step while the drive is taken out (an empty table, not `0 131072 error`).",
        "expected": "`TARGETS.md` names what CI actually executes to make the drive fail (wiping the device-mapper table so its mapping is empty), or CI loads the `error` target if that specific target is intended.",
        "observed": "`TARGETS.md` names the `error` target while CI wipes the table, leaving no target table on `/dev/mapper/drive`.",
        "impact": "Mechanism description in audit notes is inaccurate for future auditors reproducing or reasoning about the device-removal semantics (empty-table device behavior vs `error` target bio error handling). Functional tests passed on CI, so impact is documentation accuracy.",
        "recommendedFix": "Edit `docs/audits/TARGETS.md:44` to say CI wipes the device-mapper table with `dmsetup wipe_table` (leaving an empty table that refuses I/O) once with cached pages kept and once after dropping caches, or change `ci.yml` `goes` to `dmsetup load drive --table '0 <sectors> error'` + `dmsetup resume drive` if `error` target semantics were intended — keeping `TARGETS.md` and `ci.yml` identical.",
        "requiredVerification": "Diff the text of `TARGETS.md` `drive_taken_out` paragraph against `ci.yml` `goes` script, and confirm a CI `checks` run on the changed commit still passes both `Take a FAT32 volume away during saves` iterations with `2 passed, 0 ignored` each.",
    },
]

GRANTS = [
    ("seccomp filter (`Options` isolation)", "`src/os/linux/seccomp.rs`, `src/os/linux.rs`", "Restrict syscalls/network/io_uring/exec/ptrace or signal scope after worker/program isolation as options request.", "Filter admits its allowlist plus anything reachable through allowed syscalls (e.g. ioctls on kept descriptors, `fork`/`clone` where allowed); BPF arch check and x32 bit handling were read in part but full line-by-line table review did not finish before stop.", "Keep only the syscall numbers and argument checks each selected protection requires, per target table (x86-64/AArch64 only).", "Landlock/multithread syscalls and per-process CPU/memory management cannot all be blocked without breaking documented worker/input operations; where no narrower rule serves, TECHNICAL.md/API.md must say what stays allowed.", "Partial review: syscall numbers cross-checked by reviewer notes (not coordinator-reverified end-to-end); window analysis incomplete -> STOPPED.", None),
    ("Landlock ruleset layer (best-effort ABI)", "`src/os/linux/landlock_layer.rs`, `landlock = 0.4.8` usage", "Restrict filesystem writes (and scoped rights by ABI) to granted folders and deny file changes elsewhere.", "Best-effort ABI drops rights an older kernel lacks; allowed folder grants permit create/write/rename/unlink inside each granted folder; open descriptors already held stay usable where kernel does not restrict them.", "Handle only rights supported by the running ABI that the contract requires (`landlock` ABI mask read from `landlock` 0.4.8); document best-effort status via `folder_writes` outcome.", "An older kernel cannot enforce rights introduced in a newer ABI; reporting `Refused`/`Outcome` instead of assuming is required and implemented through `Protection` outcomes.", "Window not fully walked in this stopped audit; outcome reporting read at `src/os/linux.rs:1316` evidence strings.", None),
    ("`Options::signals_to_self_only` pid filter rule", "`src/protect/options.rs:77-85` doc, `src/os/linux/seccomp.rs`", "Limit signal syscalls to the process's own PID and block fcntl owner commands / O_ASYNC signal I/O.", "After `fork` a child inherits the rule naming its parent's PID and reports the protection missing until it isolates again with the option (documented in `src/protect/options.rs:78-81`); inherited rule then blocks child signals except matching PIDs.", "PID-argument BPF comparison bound to `getpid` at filter build; reinstall per child on self-isolation (as documented).", "BPF cannot retarget a compiled immediate PID after fork; self-isolation in child is the documented mechanism.", "Order documented at `src/protect/options.rs:77-85` (re-isolation required after fork); tests read in `tests/worker.rs` diff, not run locally.", None),
    ("`Isolation::enter_for_window` keeps dumpable flag on Linux", "`src/os/linux.rs:352-363` (`enter_for_window`), `prepare_secret_pages()`", "Isolate a process with a window (desktop portal dialogs, no full network break) and prepare secret memory before toolkit threads start.", "Keeping `PR_SET_DUMPABLE` unchanged lets same-user processes (subject to Yama) attach/read `/proc/PID/mem` of a window-isolated process; portal file dialogs need dumpable process (`linux.rs` comment lines 360-363).", "Clearing dumpable would refuse xdg-desktop-portal's process check; alternative is keeping dumpable only for window mode and reporting `NoMemoryReading` absent (which `enter_for_window` reports as `Refused`/not confirmed per `docs/TECHNICAL.md`).", "Portal requires non-zero dumpable; docs name that window grant per `docs/TECHNICAL.md`. Secret pages stay non-dumpable for children (`is_out_of_children`) per mode tests on CI.", "Order: `prepare_secret_pages()` now runs before `forbid_core_dumps` and toolkit threads (`linux.rs:355-358`) — closes first-secret thread-order gap; dumpable retained by design.", None),
    ("Core dump limit `RLIMIT_CORE = 0` and dumpable clearing in full isolation", "`src/protect.rs`, `src/os/linux.rs` `record_dumps_and_reading`, `src/os/unix`", "Keep core dumps off and block same-user memory reads via `/proc/PID/mem`/ptrace where isolation grants it.", "Where kernel/caller refuses dumpable clear or limit, outcome reports `Refused`; partial window before `enter` runs in the pre-isolation process by design (caller asked to isolate at a chosen point).", "`setrlimit(RLIMIT_CORE, 0)` and `prctl(PR_SET_DUMPABLE, 0)` (plus read-back) — narrowest OS primitives.", "Kernel enforces both globally per process; no narrower syscall exists.", "Before secret reads in worker start (CI worker tests on all native platforms green); local run not executed.", None),
    ("Page locking `mlock`/`mlockall`/`VirtualLock` and `MADV_DONTNEED`/working-set calls", "`src/os.rs` (`Pages`), `src/os/linux.rs`, `src/os/unix.rs`, `src/os/windows.rs`, `src/memory.rs`", "Keep secret pages out of swap (`locked`) and report `UnlockedCounts` honestly.", "Locks are best effort subject to `RLIMIT_MEMLOCK`/working-set limits; `kept` cache reuses pages and lock-retry depends on quota (`kept.rs` tests exercised under prlimit in past audits; not re-run here); on Windows locking pages requires keeping them accessible (`TARGETS.md:37`).", "Per-page `mlock` on secret pages plus `kept` reuse bounded by `MOST` (`src/os/kept.rs`); lock-all only by explicit option.", "OS page granularity and kernel working-set accounting prevent finer physical control.", "`kept` cache holds pages between allocations; `Drop` wipes used pages (`src/os/typed.rs:170` `wipe_any` read and confirmed).", None),
    ("Guard pages around secret allocations (`PROT_NONE` / `PAGE_NOACCESS`)", "`src/os.rs` (`Pages`, `unsafe impl Send/Sync` at `os.rs:536,544,775`), `src/os/unix.rs`, `src/os/windows.rs`", "Detect linear buffer overflows/underflows by unmapping access around secret pages.", "Adjacent guard pages trap stray pointers from other heap mappings on the same page only within mapping; `Send`/`Sync` of `Pages` means cross-thread pointer to mapping can fault another thread if buffer moved (`unsafe impl Send`/`Sync` read — fields are raw address+layout owned by `Pages`, standard RAII semantics).", "Two guard pages per mapping (lowest/highest), standard guard-page design.", "Hardware page protection is page-granular; byte-granular guards impossible without compiler sanitizer.", "Guard mapping before data pages; unmap whole mapping on drop; `move_between_guards` fix for `AUD-082-SEC001` present in `src/os/unix.rs` (CI green, local Miri not run).", None),
    ("`ZeroingAllocator` public `GlobalAlloc` wrapper", "`src/os/allocator.rs`, re-export `src/lib.rs:58`", "Wipe heap blocks on deallocation/reallocation for callers that install it as their allocator.", "Only wipes on normal `dealloc`/`realloc` through this allocator; does not wipe before OOM abort (`handle_alloc_error` skips Drop/dealloc of caller's old buffers) or process abort — documented in crate contracts.", "`GlobalAlloc` trait methods `alloc`/`dealloc`/`realloc` only; no extra grants.", "`GlobalAlloc` exposes no alloc-failure cleanup hook beyond std's abort.", "`AUD-082` asm review verified volatile wipe+barrier; local `asm` read not re-run (planned V2/V3 machine-code checks not executed).", None),
    ("Inherited descriptors and `OpenChannels` inventory / `close_inherited`", "`src/channels.rs:75-100, 190-245`, `src/os.rs:333` (`own_descriptor_table`), `docs/API.md:513`", "Close inherited descriptors in child (`unsafe fn close_inherited`) and let caller verify only expected descriptors remain open.", "Inventory compares descriptor numbers only (`docs/API.md:513`): an entry named in `expected` passes whatever object it is; a thread with its own fd table (`CLONE_FILES` off) is invisible unless process-wide isolation; a Unix socket peer can send new descriptors via `SCM_RIGHTS` after check — explicitly documented at `docs/API.md:513`. `InheritedError::Unreadable` leaves descriptors open when pre-close listing failed (`channels.rs:192-196`).", "Close all fd numbers above `expected` up to table limit via `/proc/self/fd` or `close_range`; report unreadable entries without closing on failed pre-listing (`channels.rs` doc at `a34da96..8ef52aa`).", "Kernel fd tables are per-thread without `CLONE_FILES`; numeric identity is the only portable fd comparison without `kcmp`.", "`close_inherited` in `src/channels.rs` (`unsafe` at 233/238 inside allowed exception); `own_descriptor_table` `unshare(CLONE_FILES)` at `src/os.rs:333` — CI `limits_come_only_from_the_process_own_folder` evidence run in CI passed with partial `not checked here` on ARM64 nested namespace (listed in observations).", None),
    ("Save staging private folders, `0o700`/`0o600` modes, staging hard links and retry lists", "`src/files.rs`, `src/files/options.rs`, `src/os/files/place.rs`, `src/os/files/removal.rs`", "Stage saves privately and replace target names without clobbering pre-existing entries (`O_EXCL`, `RENAME_NOREPLACE`, hard link checks).", "On open volumes (`allow_open_volume`) name alone tells staged entries so whatever lies at that name goes (`docs/API.md:1133`); `remove_left` records `Left` paths; `Replaced` doc promises 'Nothing that holds data of anyone else's is removed' (`files.rs:69`). `names_are_numbered` second-name `keep_second` can store `identity: None` after failed look (`place.rs:832-836`) — unconfirmed residual risk noted in observations, NOT a confirmed finding here.", "`openat` relative to held directory fds, `O_NOFOLLOW`, `0o700` folders, identity `(dev, ino)` checks where volume keeps them (`removal.rs:86`).", "Name-based unlink is unavoidable on filesystems without reliable file identifiers/open handle unlink; Unix cannot unlink by fd alone.", "Order: stage -> write+flush (`written_out` includes SMB fallback) -> look for stop signal -> link/rename -> `checked` look -> `finish` unstage/rmdir; `Left` recorded BEFORE writing (`files.rs:655`) — windows on lossy network FS explicitly documented at `docs/API.md:1129`.", None),
    ("`Windows` named pipe, nonce and process/thread DACLs + AppContainer/low integrity worker", "`src/os/windows/worker.rs`, `src/os/windows/census.rs`, `src/channels.rs` (Windows), `src/os/windows/place.rs`", "Bind worker pipe to its nonce and restrict handles via access lists/low integrity/AppContainer so non-owner processes cannot open or inject into worker.", "Access lists opened at creation restrict holders; inherited handles before narrowing or handles duplicated by a process holding `PROCESS_DUP_HANDLE` depend on access list order — partial read of worker Windows module before stop; `ci.yml:261` grants `ALL RESTRICTED APPLICATION PACKAGES` (`S-1-15-2-2`) RX on `target/` so AppContainer workers can execute test binaries.", "Pipe ACL limited to owner + worker SID and `FILE_FLAG_FIRST_PIPE_INSTANCE` where used; process/thread DACLs limited to required access masks.", "AppContainer worker needs execute/read on its binary and pipe/connect right on its channel; granting `S-1-15-2-2` RX on whole `target/` is CI build-output specific (binaries contain no secrets, public code).", "Partial: worker DACL and pipe handshake order not completely walked before stop (CI Windows MSVC/ARM64/GNU all green on exact commit, including AppContainer worker tests).", None),
    ("CI workflow `GITHUB_TOKEN` permissions, triggers and concurrency", "`.github/workflows/ci.yml:6-22`, `audit.yml`, `fuzz.yml`, `release.yml`", "Run fast gates on push/PR/dispatch (`ci.yml`), RustSec audit (`audit.yml`), fuzz campaigns (`fuzz.yml`) and release packaging/attestation (`release.yml`).", "`permissions: contents: read` top-level on `ci.yml`, `fuzz.yml`, `audit.yml` and `release.yml` (`release.yml` attest job adds `id-token: write`, `attestations: write` only for tag-push event); `release.yml` manual dispatch runs package job without attestation; paid hosted minutes spent per push/cancelled superseded runs.", "Pin actions by full commit hash (verified by `action-pins` receipt exit 0 against CI-01 table); `persist-credentials: false` on checkout (checked in `ci.yml`); `cancel-in-progress: true` except `release.yml` `false`.", "Attestation requires OIDC token (`id-token: write`) and `attestations: write` scoped to attest job only — narrowest form used.", "`release.yml` `package` has `needs: [checks, audit, fuzz]` so package cannot build on failed checks; `attest` has `if: github.event_name == 'push' && github.ref_type == 'tag'` and `needs: package`.", None),
    ("CI artifact upload and package provenance attestation", "`.github/workflows/release.yml` (`package`, `attest` jobs), `.github/workflows/fuzz.yml` (`upload-artifact` on failure)", "Publish `release-package` artifact (`.crate` + SHA256SUMS) before tag and attest its build provenance on tag push; keep crash inputs on fuzz failure.", "`upload-artifact` with `if-no-files-found: error` on release package and `if-no-files-found: ignore` on fuzz artifacts; downloaded artifact on attest step only from `needs: package` in same run — no cross-run artifact substitution; SHA256SUMS inside same artifact (transfer checksum, not signature — attestation is provenance).", "`actions/upload-artifact`/`download-artifact`/`attest` pinned to CI-01 hashes (`action-pins` exit 0).", "Reproducible `.crate` bytes attested from GitHub-hosted runner build; local reproducibility check of `.crate` was NOT run before stop (part of `supply.sh`, never reached).", "Package builds only after `checks`, `audit`, `fuzz` succeed; tag vs manifest version checked in `package` step before `cargo package`.", None),
    ("Window capture exclusion (`SetWindowDisplayAffinity` / macOS sharing/capture policy)", "`src/window.rs:54-79`, `src/os/windows/capture.rs`, `src/os/apple/capture.rs`", "Exclude a named window from screen capture where OS supports it.", "Exclusion hides window pixels from OS capture APIs, not from window hooks/DLLs in same process or screen-level capture paths the OS does not mediate; caller passes raw `NonNull<c_void>` window handle (`pub unsafe fn exclude_from_capture` allowed by AGENTS.md with caller contract).", "Single display-affinity / sharing-state call on caller-owned window handle; `isKindOfClass:` class check on macOS (`R1-SEC004` verified in register).", "Window server APIs take window handles/pointers; caller must own valid window (unsafe contract documented).", "Capability excluded on unsupported OS with `Unsupported`/reported status (wasm fallback tested in CI `wasm` job).", None),
    ("`KeepAwake` inhibitors (systemd-inhibit child, macOS assertions, Windows power requests)", "`src/awake.rs`, `src/os/linux/awake.rs`, `src/os/apple/awake.rs`, `src/os/windows/awake.rs`", "Prevent sleep while secret computation/save runs so user interaction is not interrupted mid-write.", "On Linux spawns `systemd-inhibit` child holding pipe (`linux/awake.rs` fields `child`, `input` read in reviewer notes); inherits process environment/fds at spawn before isolation (`KeepAwake` rustdoc tells caller to call before isolation); hold may be absent (`not checked here: the hold in logind's list` seen in CI `checks`, ARM64, i686 logs — system outside login session).", "Inhibitor lock held only for lifetime of `KeepAwake` (drop closes pipe/terminates inhibitor child).", "logind requires a D-Bus/inhibit client; `systemd-inhibit` child is the chosen transport and documented in rustdoc.", "Reported `KeepAwake` outcome checked by `awake::tests` with `--nocapture` on CI: `not checked here: logind gave no inhibitor of sleep` recorded on Linux runners without login session (listed explicitly).", None),
    ("Saved file staging descriptor retention and `OpenChannels` after leftovers", "`src/channels.rs:75-90`, `src/files.rs` (`Left`, `_beside` fields), `docs/API.md:513`", "Keep staging holder and destination folder descriptors open so deferred cleanup (`remove_left`) can retry removal relative to held handles after failures or drive removal.", "Leftover `Left` records hold folder fds until `remove_left` removes them (on Unix to end of program on taken-out drives, documented `channels.rs:84-90` and `API.md:513`); an unnoticed leftover narrows strict `OpenChannels::only` cleanliness if caller does not name/close — documented tradeoff with `only_since`.", "Hold `Arc<File>` on private staging holder and destination folder only for records not yet removed (`place.rs` `Left` fields read).", "Deferred removal after parent directory renames or unlinks needs an open directory handle to stay anchored (path strings alone race with rename).", "Records added before write (`note(place.left(&staged))` in `staged_file`), removed by `forget` only after `Left::remove` returns `Ok(true)` (`files.rs:624-627`); `Ok(false)` intentionally not retried and documented at `API.md:1133`.", None),
]


def matrix_and_ci():
    step_notes = {}
    for job_name, jv in ci_steps.items():
        parts = []
        for step, sv in jv["steps"].items():
            if sv["libBlocks"] or sv["customOk"] or sv["customPart"] or sv["customIgnored"]:
                parts.append(
                    f"{step}: libtest blocks {sv['libBlocks']} ({sv['libPassed']}p/{sv['libFailed']}f/{sv['libIgnored']}i), "
                    f"non-libtest check lines {sv['customOk']} ok + {sv['customPart']} partial-ok + {sv['customIgnored']} ignored, failed {sv['libFailed'] + sv['customFailed']}"
                )
        step_notes[job_name] = "; ".join(parts)

    job_by_target = {
        "x86_64-unknown-linux-gnu": ["checks"],
        "aarch64-unknown-linux-gnu": ["native (ubuntu-24.04-arm, true)"],
        "i686-unknown-linux-gnu": ["linux-32"],
        "aarch64-apple-darwin": ["native (macos-latest)"],
        "x86_64-apple-darwin": ["native (macos-15-intel)"],
        "x86_64-pc-windows-msvc": ["native (windows-latest, true, -D warnings -C link-arg=/CETCOMPAT)"],
        "aarch64-pc-windows-msvc": ["native (windows-11-arm, true)"],
        "x86_64-pc-windows-gnu": ["native (windows-latest, x86_64-pc-windows-gnu)"],
        "x86_64-linux-android": ["android-emulator (34)", "android-emulator (35)"],
        "aarch64-apple-ios-sim": ["ios-simulator"],
        "wasm32-unknown-unknown": ["wasm"],
    }
    optional_clippy_only = {"armv5te-unknown-linux-gnueabi", "aarch64-linux-android", "aarch64-apple-ios"}
    required_ordinary = {
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
        "x86_64-pc-windows-gnu",
        "x86_64-linux-android",
        "aarch64-apple-ios-sim",
        "wasm32-unknown-unknown",
    }

    rows = []
    for t in targets:
        if t == "x86_64-unknown-linux-gnu":
            cl_recs = ["clippy-host-default", "clippy-host-all-features"]
        else:
            cl_recs = [f"clippy-all-{t}"]
            if f"clippy-default-{t}" in receipts:
                cl_recs.append(f"clippy-default-{t}")
        cl_ok = all(r in receipts and receipts[r]["exitCode"] == 0 for r in cl_recs)
        cl_evidence = ", ".join(f"{r} exit 0, log sha256 {receipts[r]['logSha256'][:16]}..." for r in cl_recs if r in receipts)
        if t in optional_clippy_only:
            row = {
                "package": "secret-protection-core",
                "target": t,
                "profile": "Clippy `--all-targets` (default and/or `--all-features`)",
                "features": "default and all-features (per receipts)",
                "environment": "Local Linux x86-64 cross `cargo clippy` (metadata check only); no CI runner link or run",
                "required": False,
                "clippy": "passed" if cl_ok else "not-run",
                "link": "not-run",
                "run": "not-run",
                "runner": None,
                "checks": "Clippy only; link and tests not run in CI or locally",
                "evidence": f"Local receipts (sha256 in evidence receipts): {cl_evidence}. Link/run not executed before audit stopped (and CI lints only, per TARGETS.md).",
                "revision": B,
            }
        else:
            jobs_for = job_by_target[t]
            all_green = all(ci_steps[j]["conclusion"] == "success" and ci_steps[j]["headSha"] == B for j in jobs_for)
            cl_jobs_ok = True
            if t == "wasm32-unknown-unknown":
                wk = ci_steps["wasm"]["steps"].get("Run the WebAssembly checks in Node", {})
                spec = wk.get("special", [])
                checks_str = "CI wasm Node groups (54 checks total across groups: 9+4+7+4+13+7+7+3) plus leftovers/floor walk; local Node not run before stop: " + "; ".join(spec[:4])
            else:
                checks_str = " | ".join(f"{j}: {step_notes[j]}" for j in jobs_for)
            env = {
                "x86_64-unknown-linux-gnu": "GitHub Actions `ubuntu-24.04` native Linux x86-64 (kernel/page size in CI log; local tests not run)",
                "aarch64-unknown-linux-gnu": "GitHub Actions `ubuntu-24.04-arm` native ARM64 Linux",
                "i686-unknown-linux-gnu": "GitHub Actions `ubuntu-24.04` x86-64 host with gcc-multilib 32-bit glibc (`i686-unknown-linux-gnu`)",
                "aarch64-apple-darwin": "GitHub Actions `macos-latest` Apple silicon macOS (16 KiB pages class; hardened runtime jobs included)",
                "x86_64-apple-darwin": "GitHub Actions `macos-15-intel` Intel macOS (4 KiB pages; hardened runtime jobs included)",
                "x86_64-pc-windows-msvc": "GitHub Actions `windows-latest` MSVC x86-64 linked with `/CETCOMPAT`, RustFLAGS `-D warnings -C link-arg=/CETCOMPAT`",
                "aarch64-pc-windows-msvc": "GitHub Actions `windows-11-arm` native ARM64 Windows MSVC",
                "x86_64-pc-windows-gnu": "GitHub Actions `windows-latest` MinGW `x86_64-pc-windows-gnu` native Windows",
                "x86_64-linux-android": "GitHub Actions `ubuntu-24.04` Android x86_64 emulator with KVM on API 34 and API 35, shell user `/data/local/tmp`, `CI=true RUST_TEST_THREADS=1`",
                "aarch64-apple-ios-sim": "GitHub Actions `macos-latest` booted iPhone simulator (`xcrun simctl spawn`, `SIMCTL_CHILD_CI=true`)",
                "wasm32-unknown-unknown": "GitHub Actions `ubuntu-24.04` release wasm module run in Node 26.15.1 (CI-pinned), plus local Clippy only",
            }[t]
            run_out = "passed" if all_green else "not-run"
            row = {
                "package": "secret-protection-core" if t != "wasm32-unknown-unknown" else "secret-protection-core (and `wasm/` checks module)",
                "target": t,
                "profile": "CI as `ci.yml` defines (test profile + release stack tests on native jobs)" + ("" if t == "wasm32-unknown-unknown" else "; local Clippy `test`/`all` checks"),
                "features": "default in CI `cargo test`; `--all-features` in Clippy/rustdoc; CI focused `fault-injection` doc and `nfkd` on host",
                "environment": env,
                "required": t in required_ordinary,
                "clippy": "passed" if cl_ok else "not-run",
                "link": "passed" if all_green else "not-run",
                "run": run_out,
                "runner": "GitHub Actions native/hosted runner on exact commit" if t != "wasm32-unknown-unknown" else "Node 26.15.1 on GitHub Actions runner",
                "checks": checks_str + " (log-line counts per step from ANSI-cleaned logs; custom lines outside libtest blocks; overlapping focused steps listed separately, never summed into one unique total)",
                "evidence": f"Local Clippy receipts: {cl_evidence} (all local Clippy exit 0). Native/link/run from GitHub Actions run 51842304652, exact `head_sha` `{B}`: jobs " + ", ".join(f"`{j}` (id {ci_steps[j]['jobId']}, conclusion {ci_steps[j]['conclusion']})" for j in jobs_for) + f" {LOCAL_TAG} (`ci-logs/job-<id>.log` and `ci-step-summary.json`). Local host tests, local i686 tests and local Node run were NOT executed (pipeline stopped during static stage).",
                "revision": B,
            }
        rows.append(row)
    return rows


TARGET_MATRIX = matrix_and_ci()

NA_WALLET = "Wallet-application surface (mnemonic/BIP39/HD paths/transactions/PSBT/SeedQR/SLIP-39/SSKR/discovery/providers) does not exist in this secret-protection library crate; V2 section 17 (line 515) marks such checks not-applicable."
NA_BROWSER = "Browser page / DOM / CSP / iframe / vault transport surface does not exist in this native OS protection library crate; V2 section 17 marks such checks not-applicable."

LEDGER_MAP = {
    "CHECK-SEC-001": ("blocked", "Secret owner types and memory buffers across all OS modules", "Partial coordinator source trace (`Secret`, `SecretVec` pages/heap, `Nfkd`, `read_from` buffer grow/wipe, `equal_bytes`, `zeroize` locked source) plus stopped sub-reviewer pass", f"Partial trace only; 3 sub-reviewers stopped at ~13 min before final reports. Rejected spare-capacity hypothesis after reading `zeroize` 1.9.2 `spare_capacity_mut()` (`vec.rs`/`zeroize lib.rs:505-517`); `read.rs:63-74` wipe-on-grow traced. Full snapshot trace not completed -> STOPPED."),
    "CHECK-SEC-002": ("not-applicable", "Browser vault/CSP/sandbox", "None", NA_BROWSER),
    "CHECK-SEC-003": ("not-applicable", "Network egress of wallet tools", "Reviewed isolation network-denial code paths under SEC-009/SEC-010 instead", "Crate has no HTTP/SDK requests; network restrictions it grants workers are evaluated under `CHECK-SEC-008`/`SEC-010` (partial). Wallet provider secret-guard checks do not apply."),
    "CHECK-SEC-004": ("blocked", "Randomness and nonce/token generation (`staged_name`, Windows pipe nonce, RandomState)", "Source spot-check of `staged_name()` (`src/files.rs:633-637`)", f"Crate performs no encryption/KDF/signature schemes. `staged_name()` hashes pid under a fresh `RandomState::new()` per call (64-bit hash name, `O_EXCL` collision loop `files.rs:651-661`) — adequate for collision-avoidance naming, not used as a cryptographic key. Full review of worker nonce generation on Windows not completed before stop."),
    "CHECK-SEC-005": ("blocked", "Secret lifecycle, unwinding and exceptional paths", "Partial source reading of `Secret`/`SecretVec`/`Nfkd`/`Drop`/stack guards and prior register cross-check", "Partial only; local fault-injection tests and release abort consumer NOT run locally (CI ran `fault-injection` doc test and `abort_on_panic` on exact commit: CI `checks` step `Run a build that aborts on a panic on a terminal` 0 failed). Full lifecycle matrix not completed."),
    "CHECK-SEC-006": ("not-applicable", "Browser DOM/HTML injection and Web storage", "Display escaping reviewed under `CHECK-SEC-009`/fuzz scope instead", "No DOM, HTML or browser storage in crate. Terminal display escaping is checked under `display`/`terminal_filter` fuzz targets and input modules (partial read)."),
    "CHECK-SEC-007": ("blocked", "Availability bounds and input limits (read limits, frame caps, sequence caps)", "Partial reading of `read.rs` bounds (`saturating_add(1)`), `terminal_filter` 64-byte interior limit (`LONGEST=64`), fuzz target caps", f"Not completed on whole snapshot; boundary caps reviewed in part (`terminal_filter.rs:13,43`, `read.rs:61`). Runtime boundary tests not run locally before stop. Candidate `console_unit` loop bound gap filed as `AUD-085-FUN001` under API-005."),
    "CHECK-SEC-008": ("blocked", "Grants and mechanisms (runtime OS grants, descriptors, permissions, CI workflows and tokens)", "Grants table built from read code/docs/workflows; CI action pins verified locally (`action-pins` exit 0)", f"Grants section has 16 entries, including narrow and bounded ones; full isolation-order walk of every grant and comparison with prior grants list was not completed because audit stopped. `action-pins` receipt exit 0 (`{receipts['action-pins']['logSha256'][:16]}...`)."),
    "CHECK-SEC-009": ("blocked", "Rust soundness on every target (unsafe ledger, sizes/casts, FFI, process state, secret copies, CT compare)", "Unsafe inventory over all `src/**/*.rs`, non-test unsafe placement filter, CORE-15 measurement, locked `subtle`/`zeroize` reading", f"Inventory: 934 unsafe-mention lines across 55 files (`unsafe-lines.json` {LOCAL_TAG}); non-test `unsafe` outside `src/os`/`src/os.rs` and allowed AGENTS items = 0 (verified by filtered line list; `session.rs` hits are test-only). Non-test `unsafe` blocks each preceded by SAFETY comments per clippy `undocumented_unsafe_blocks` (27 Clippy receipts exit 0). Constant-time host/32-bit assembly and MIR/IR reads planned under V3 SEC-011/012 were NOT run; Miri/ASan not run. Sub-reviewers' partial soundness reading not finished."),
    "CHECK-SEC-010": ("blocked", "Processes, IPC and same-user attacker (endpoints, workers, pipes, `/proc/PID/fd`, ptrace/Yama, seccomp arch/x32)", "Partial reviewer reading of worker/channels/seccomp/syscalls and coordinator read of `channels`/`OpenChannels` docs and CI Yama steps", f"Seccomp syscall-number cross-check was scripted by reviewer 3 in notes (not coordinator-reverified in full); pipe/DACL holder lifetime and post-fork async-signal-safety audit not finished. CI on exact commit ran `checks` Yama `ptrace_scope=0` step and worker tests on all native runners with 0 failures (see CI table). Local `named-*` userns/worker tests not run."),
    "CHECK-FUN-001": ("not-applicable", "BIP39/entropy/seed", "None", NA_WALLET),
    "CHECK-FUN-002": ("not-applicable", "HD derivation/coins", "None", NA_WALLET),
    "CHECK-FUN-003": ("not-applicable", "BIP85/BIP38/messages/Silent Payments", "None", NA_WALLET),
    "CHECK-FUN-004": ("not-applicable", "Scripts/descriptors/multisig", "None", NA_WALLET),
    "CHECK-FUN-005": ("not-applicable", "Transactions/PSBT", "None", NA_WALLET),
    "CHECK-FUN-006": ("not-applicable", "Wallet recovery/backup formats", "None", NA_WALLET),
    "CHECK-FUN-007": ("not-applicable", "Discovery/providers/accounting", "None", NA_WALLET),
    "CHECK-API-001": ("failed", "Dependency and OS data contracts (`libc`, `windows-sys`, `landlock`, registry page-file list format, `zeroize`/`subtle`)", "Locked source reading (`zeroize`, `subtle`, checksums vs `.crate` archives) and cross-check of Windows registry `REG_MULTI_SZ` formats", "Finding `AUD-085-FUN002`: `ExistingPageFiles` entries passed through `PagingFiles` two-size stripping (`src/os/windows/swap.rs:32-40`, `src/swap.rs:167-189`). Critical dependency sources match verified `.crate` archives (865+ files across 7 crates, 0 mismatches, `dependency-source-integrity.json` local)."),
    "CHECK-API-002": ("blocked", "Async/cancellation/deadline state (worker calls, deadlines, signal cancellations, `Worker::end`) `V2 async state mapped to worker cancellation/deadlines`", "Partial reading by reviewers of `worker.rs`, `signals.rs` and `Worker::end` docs (`src/worker.rs:511-521`)", "Sub-reviewers stopped before reporting async/deadline verdicts; local deadline/cancellation tests not run (CI `worker` suite passed on exact commit on native runners)."),
    "CHECK-API-003": ("not-applicable", "Monetary export schemas CSV/XLSX/amounts", "None", NA_WALLET),
    "CHECK-API-004": ("blocked", "Encoding and text/byte interoperability (UTF-8/UTF-16, `Nfkd` NFKD, `displayable` escapes, non-UTF8 `OsStr`)", "Read `display.rs` (`displayable`, `displayable_os`, `undisplayable`, `read_back`), `nfkd.rs`, fuzz `page_files`/`mappings` targets", "`display.rs` and `Nfkd` checked by reviewer 1 and coordinator (no defect found in read paths); official Unicode 18.0.0 `NormalizationTest.txt` vector run against public `Nfkd` was prepared but NOT executed (`selectedV3Checks`); local `nfkd::` test filter not run."),
    "CHECK-API-005": ("failed", "Platform fallbacks and boundary inputs (sizes, deadlines, EINTR/EAGAIN/EOF, trailing-dot/space names, OOM, non-UTF8 paths, wasm `Unsupported`)", "Partial source trace of Windows paths and console reads, fuzz `Unsupported` wasm checks from CI, feature checks locally", "Findings `AUD-085-API001` (Windows dot/space names shortened below 247 UTF-16 units on `new_private_*`/`Folder::create`) and `AUD-085-FUN001` (`console_unit` stale last error on 0-byte read -> `Interrupted`/loop on EOF). Local boundary test suites not run before stop."),
    "CHECK-BLD-001": ("blocked", "Manifest, flags and feature composition", "Local feature-composition `cargo check` matrix (`no-default-features`, `nfkd`, `fault-injection` on host, i686, wasm32) + MSRV check + manifest/lints read", f"9 feature-check receipts all exit 0 (`features-none*`, `features-nfkd*`, `features-fault-injection*` on host/i686/wasm) and `msrv-1.100.0` (`cargo +1.100.0 check --locked --all-targets --all-features`) exit 0 (logs {LOCAL_TAG}). Full feature runtime suites (all-features vs default tests) not run locally; partial check -> blocked overall."),
    "CHECK-BLD-002": ("not-run", "Matrix depth and runtime sampling of feature profiles", "Local tests not started", "Host debug/release/all-features `cargo test` commands never started before early stop; CI on exact commit ran default tests plus focused feature doctests on native jobs (credited in Target matrix)."),
    "CHECK-BLD-003": ("blocked", "Lockfiles, source provenance and licenses (advisories, bans, sources, notices, hashes)", "SHA-256 check of all cached `.crate` archives against 3 lockfiles + byte comparison of unpacked sources of 7 critical crates + `notices_check.py` + local action pins", f"All registry `.crate` archives in 3 lockfiles (17 root, 26 fuzz, 15 wasm; 58 total) matched lock SHA-256 (0 mismatches); 7 critical crates' unpacked non-normalized files match tarballs (0 mismatches); `notices-verify` exit 0 (notice package/version pairs match `cargo tree`). `cargo deny` advisories/bans/sources and `cargo audit` were NOT run (supply stage never started) -> check blocked. `THIRD_PARTY_NOTICES.md` license terms spot-read (MIT/Apache present); full legal review partial."),
    "CHECK-BLD-004": ("blocked", "Canonical WASM and Docker bytes", "Read `wasm/Cargo.toml`, `wasm/run.mjs` groups and CI `wasm` job log on exact commit; local clippy/fmt on wasm manifest", f"Local `cargo fmt --manifest-path wasm/Cargo.toml --check` and `clippy-wasm` exit 0; CI `wasm` job on exact commit built release `.wasm` and Node reported all groups 100% (9/9, 4/4, 7/7, 4/4, 13/13, 7/7, 7/7, 3/3, leftovers 6/6, floor walk 3264/3264). Crate ships no committed canonical `.wasm` binary or Docker reproducible build (`wasm/` is test checks module); canonical Docker check not-applicable (Docker build not configured in repo). Check blocked overall pending local wasm build/run and package hash comparison."),
    "CHECK-BLD-005": ("failed", "Artifacts, CI and release workflows", "Read all 4 workflows and `TARGETS.md` reconciliation; verified `action-pins` locally; downloaded exact-commit CI logs; `cargo package` NOT run", "Finding `AUD-085-DOC002` (`TARGETS.md` names `error` target, `ci.yml` uses `dmsetup wipe_table`). Positive CI evidence on exact commit `8ef52aa`: all 12 jobs of run 51842304652 `success` (`ci-jobs-51842304652.json` local). Release artifact reproducibility (`cargo package` twice) and package attestation of `8ef52aa` not run (commit is untagged post-release commit; tag `v0.5.0` points to `af9e0ff`, signature verified)."),
    "CHECK-BLD-006": ("blocked", "Every target linked and run (lint, link, run separate; native CI exact commit)", "Local Clippy on all 14 TARGETS triples (27 receipts exit 0); exact-commit CI run 51842304652 all 12 jobs `success`; local host/i686/wasm tests not run before stop", f"Local link+run suites (debug/release host tests, i686 native tests via zig, local Node run, Wine subset) never started before stop -> recorded `not-run` locally; CI native link/run credited separately in Target matrix per V2 17.2. Per-target matrix has all 14 TARGETS triples; no failed matrix row."),
    "CHECK-BLD-007": ("failed", "Dynamic analysis minimum (Miri, sanitizers, fuzzing, feature combos, supply chain, lints beyond gate)", "Only partial local lints beyond gate started (non-enforced, interrupted); Miri/ASan/fuzzing/cargo audit/deny never started; fuzz target static review partial", f"Finding `AUD-085-DOC001` (`mappings` fuzz target skips LF inputs despite `TARGETS.md` 'any bytes' claim). Dynamic analysis NOT executed locally: **0 fuzz targets run**, **0 Miri runs**, **0 ASan runs**, 0 sanitizer crashes claimed. `lints-beyond-x86_64-unknown-linux-gnu` interrupted before receipt (log without exit code kept {LOCAL_TAG}, not credited). Lints `clippy-fuzz` (`--cfg fuzzing`) and `clippy-wasm` passed locally."),
    "CHECK-ARC-001": ("blocked", "Ownership, imports and composition seams", "Module map and exports read (`src/lib.rs` re-exports, module tree, `Cargo.toml` features); reviewers partly traced module callers", "Full resolved import/cycle and caller-seam audit not completed before stop (reviewers 1–3 stopped mid-review)."),
    "CHECK-ARC-002": ("not-run", "Dead code, duplication and false positives", "Not executed separately", "Whole-snapshot dead-code/duplication check not completed; Clippy default lints clean (no dead_code warnings) but rule requires manual review beyond lints -> recorded `not-run` for full task."),
    "CHECK-ARC-003": ("not-run", "Comments, tests and production-path fidelity", "Partial spot-checks during findings (e.g. SAFETY comment on `console_unit` found inaccurate on success path -> `AUD-085-FUN001`)", "Whole-snapshot comment/test fidelity review not completed; partial examples captured in findings (`console.rs:764` SAFETY comment says ReadConsoleW set last error on success path)."),
    "CHECK-ARC-004": ("blocked", "Workspace coding rules on the whole snapshot (CORE-*, RUST-*, TOOL-*)", "Measured CORE-15 file lengths on every `.rs` file in `src/`, `tests/`, `fuzz/fuzz_targets`, `wasm/src`, `examples`; scanned non-test `unsafe` placement; checked RUST-01 lints tables and `clippy.toml`", f"CORE-15: 0 files over 800 code lines without header `long:`/`CORE-15` exception (`core15-lines.json` local; files with `// long:` reason on line 1 such as `src/swap.rs` carry written exceptions); function 150-line gate enforced by `clippy::too_many_lines` in all 27 passing Clippy runs. RUST-01 lints tables present in root, `fuzz` (with written reason for fuzz unwrap/assert lints) and `wasm`. RUST-07 placement clean on measured non-test unsafe lines. RUST-16 CI runner coverage green on exact commit (`native` jobs run tests); RUST-18 fuzz-target review partial (`AUD-085-DOC001`). Full review of all CORE-* review rules incomplete -> blocked."),
    "CHECK-UI-001": ("not-applicable", "Browser UI viewports and files", "None", "The crate is a native library with no HTML pages or browser viewports (no browser UI exists in this crate; terminal behaviors are evaluated under API/SEC checks)."),
    "CHECK-UI-002": ("not-applicable", "Browser navigation, inputs and tab state", "None", "No browser navigation, tabs or DOM state exists in this crate."),
    "CHECK-UI-003": ("not-applicable", "Browser secret visibility popovers/QR/accessibility", "None", "No browser reveal controls, QR popovers or ARIA tree exists in this crate."),
    "CHECK-DOC-001": ("failed", "User-facing capability and safety descriptions (`README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/*.md`, rustdoc)", "Read `README`/`SECURITY` excerpts, `TARGETS.md`, `docs/API.md` and `docs/TECHNICAL.md` relevant sections against traced code; rustdoc built for host + all 13 other triples with `-D warnings` (14 rustdoc receipts exit 0)", "New findings `AUD-085-API001` (rustdoc/TECHNICAL.md dot/space rationale contradicts `wide_path` threshold behavior), `AUD-085-DOC001` and `AUD-085-DOC002` (`TARGETS.md` mismatches). `rustdoc-host` and 13 cross `rustdoc-<triple>` all exit 0 with `RUSTDOCFLAGS=-D warnings` (`receipts-summary.json`). Full read of README/SECURITY/CHANGELOG not completed -> findings reported, remaining doc sweep incomplete."),
    "CHECK-DOC-002": ("blocked", "Commands, metadata, links, legal materials and vulnerability channel", "Verified `Cargo.toml` repository/license/description, `dprint` links formatting via `dprint check` (0.67.1 and 0.63.0 exit 0), `action-pins` exit 0, notices match; signature verification with key `SHA256:lDODtP3Ip3KLwvWPChsX3XL4jKpw1sp6WhcmQuLBeko`", "Local relative-link sweep and GitHub private-vulnerability-reporting settings GET were not executed before stop; `THIRD_PARTY_NOTICES.md` package/version match passed (`notices-verify` exit 0; initial shell `notices` harness quoting error retained and superseded)."),
    "CHECK-DOC-003": ("passed", "Audit records and evidence consistency for this run's own records and receipts", "Programmatic validation of generated MD/JSON pair, IDs, 40 check IDs, 14 target rows, schemas, receipt hashes, evidence git-ignore status and privacy regex", "Validator results written to `report-validation.json` (local evidence) by the run that generated this record; shared `audit-report.schema.json` and `audit-version.schema.json` validation recorded there along with explicit Rust-profile `STOPPED` enum result. See `#### Checks` and `report-validation.json`."),
    "CHECK-DOC-004": ("blocked", "Claims per target across README/guides/SECURITY.md", "Read `TARGETS.md` support/runner claims and CI job mapping for all 14 rows; partial mapping of docs claims to tests", "Target matrix maps each `TARGETS.md` row to Clippy receipts and exact-commit CI runner jobs. Full README/API/SECURITY per-claim test mapping on each named target not completed before stop (partial gaps recorded as `AUD-085-DOC001`/`AUD-085-DOC002`)."),
}

CHECKS = []
for item in plan:
    cid = item["checkId"]
    outcome, scope, method, evidence = LEDGER_MAP[cid]
    CHECKS.append(
        {
            "checkId": cid,
            "category": f"{cid.split('-')[1]} / {item['title']}",
            "scope": scope,
            "method": method,
            "outcome": outcome,
            "snapshot": B,
            "evidence": evidence,
        }
    )

SELECTED_V3 = [
    {"checkId": "CHECK-SEC-011", "outcome": "not-run", "scope": "Secret paths (`Secret`, `SecretVec`, `SecretText`, `Nfkd`, `equal_bytes`, `TerminalFilter`) on host and i686 in release; library IR/MIR + LTO consumer artifact", "evidence": "Planned via `deep-checks machine-code` (binary verified present at workspace `.github/audits/tools/deep-checks/target/release/deep-checks`), never executed because audit stopped before V3 stage. Existing V2 `asm` command not re-run either."},
    {"checkId": "CHECK-SEC-012", "outcome": "not-run", "scope": "Same extracts for branches/divisions/selects/memory indices; `opt-level=z` not applicable (crate release profile sets no `opt-level=z`)", "evidence": "Not executed (stopped before V3 stage). `equal_bytes` wrapper in `src/compare.rs` delegates to `subtle` slice `ct_eq` whose loop uses `black_box` volatile read barrier (`subtle` 2.6.1 `lib.rs:222-233, 313-331`, read as source evidence only, not compiled-code proof)."},
    {"checkId": "CHECK-SEC-013", "outcome": "not-run", "scope": "`equal_bytes` two-class dudect timing >= 10^6 measurements on pinned idle core + Memcheck secret-marks with leaky `==` positive control", "evidence": "Templates inspected (`deep-checks/templates/timing.rs` and `secret_marks.rs`) and Valgrind 3.26.0 binary/`VALGRIND_LIB` verified working earlier in session, but harness was never built or run (stopped before V3 stage). No timing/constant-time measurement claim is made."},
    {"checkId": "CHECK-FUN-008", "outcome": "not-run", "scope": "`Nfkd` against official Unicode 18.0.0 `NormalizationTest.txt` c5 NFKD column and conformance invariants (independent of crate code and `unicode-normalization` iterator)", "evidence": "Official vector file `NormalizationTest-18.0.0.txt` (Unicode 18.0.0 tables match `unicode-normalization` 0.1.26 `UNICODE_VERSION = (18, 0, 0)`) identified and hashed (SHA-256 `25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3`), but vector binary not built/run. Existing `nfkd` fuzz target uses `unicode-normalization` iterator (shared table ancestry, though credited by V3 as reference)."},
    {"checkId": "CHECK-API-006", "outcome": "not-run", "scope": "`deep-checks panics` on release consumer binary + `RUSTFLAGS=-C panic=abort` nightly tests with `-Z panic-abort-tests`", "evidence": "Never executed before stop."},
    {"checkId": "CHECK-API-007", "outcome": "not-run", "scope": "`deep-checks stack-sizes` on nightly `-Z emit-stack-sizes` build for documented stack need (~134 KiB `with_cleared_stack` at `docs/API.md:816`)", "evidence": "Never executed before stop; llvm-readobj from 1.100.1 toolchain present."},
    {"checkId": "CHECK-API-008", "outcome": "not-run", "scope": "`alloc_failure` template on selected public paths with explicit contract-based allowed endings (`try_with_capacity` `[Returned]`, page-backed vs GlobalAlloc distinction documented)", "evidence": "Never built or executed before stop. Source reading noted most native secret buffers allocate via OS page mappings rather than GlobalAlloc (`try_with_capacity` uses `Pages`/`Typed`, `src/protect/vec.rs:50` and `read.rs` `buffer`), so GlobalAlloc fault count on those paths would be small and must not be overclaimed as mmap OOM coverage."},
    {"checkId": "CHECK-ARC-005", "outcome": "not-run", "scope": "Bounded mutation on scratch copy of `src/compare.rs`, `src/display.rs`, `src/terminal_filter.rs` with `deep-checks mutants-summary`", "evidence": "Never started (stopped before V3 stage). No mutation executed in place on any checkout."},
    {"checkId": "CHECK-ARC-006", "outcome": "not-run", "scope": "Preconditions/units table for 20+ internal boundaries (bytes/pages, KiB, UTF-8 vs UTF-16 units, CCC indices, `FRAME_LIMIT`, stack margins/steps)", "evidence": "Never written or completed before stop."},
    {"checkId": "CHECK-BLD-010", "outcome": "not-run", "scope": "`deep-checks lockfiles` + critical dependency reading (partial archive checksum/source-match evidence recorded under V2 `CHECK-BLD-003`)", "evidence": "`deep-checks lockfiles` and `cargo semver-checks` were in `supply.sh` which never started. Partial manual evidence only: 58 `.crate` archives' SHA-256 match lockfiles and 7 critical crates' extracted sources match their verified archives; `zeroize` `Vec::zeroize` and `subtle` `ct_eq` code read."},
]

EXEC_EVIDENCE = {
    "startedUtc": "2026-12-25T20:35:10Z",
    "completedUtc": completion_ts,
    "stoppedEarly": True,
    "stopReason": "Scope stopped early before execution stages after static checks and partial parallel source reviews",
    "localReceiptsTotal": receipts_data["receiptCount"],
    "localReceiptsExitZero": receipts_data["exitZero"],
    "localReceiptsNonZero": receipts_data["nonZero"],
    "interruptedReceiptWithoutExit": "lints-beyond-x86_64-unknown-linux-gnu (non-enforced lints run; log retained, no .command.json receipt, not credited as pass)",
    "fuzzTargetsRun": 0,
    "fuzzTargetsPlanned": 15,
    "fuzzBudgetSecondsPerTarget": 30,
    "fuzzInnerMaxTotalTimeSeconds": 27,
    "fuzzOuterTimeoutSeconds": 29,
    "fuzzHardKillSeconds": 30,
    "miriRuns": 0,
    "asanRuns": 0,
    "localTestSuitesRun": 0,
    "supplyAuditCommandsRun": 0,
    "repositoryHeadAtHandoffNote": "Reviewed commit stays 8ef52aa (unchanged in history and verified reachable); external session moved local main HEAD to 887c4898a76abb503559f07957fd838b2d9364ad during wrap-up. Later commits not reviewed here.",
    "ciRunId": 51842304652,
    "ciRunHeadSha": B,
    "ciJobsTotal": 12,
    "ciJobsConclusionSuccess": sum(1 for j in ci_steps.values() if j["conclusion"] == "success"),
    "subReviewersStoppedWithoutFinalReport": 3,
    "subReviewerModel": "kimi-code/k3.2-flash",
    "subReviewerEffort": "max",
    "coordinatorModel": "kimi-code/k3.1-pro",
    "coordinatorEffort": "high",
    "snapshotIntegrityAtStop": "All 449 tracked files in the command snapshot match commit tree and SHA-256 manifest, zero extra files (integrity-final.json)",
    "snapshotDir": "workspace `tmp/kimi-aud085/src` (git-archive extraction of commit 8ef52aa)",
    "workBuildDirRemovedAfterStop": "workspace `tmp/kimi-aud085-work` (~2.1 GB temporary build output removed after stopping to restore free disk space; logs and receipts retained in evidence)",
    "procedureSchemaNote": "Verdict is STOPPED per AUDIT_STANDARD.md (report numbering: an audit stopped before its report has verdict STOPPED and a round in JSON). `audit-version.schema.json` and shared `audit-report.schema.json` validate this record; `audit-report-rust.schema.json` restricts `verdict` to PASS/INCOMPLETE/FAIL and forces FAIL for open releaseBlocking findings, so a truthful STOPPED round cannot validate against that profile. Exact validator output is recorded in `report-validation.json`.",
}

OBS_EXTRA = [
    "Unconfirmed candidate (hypothesis, NOT a finding — no runtime probe run): `names_are_numbered` second-name cleanup identity. In `src/os/files/place.rs:814-841`, when `link_new` for trial second name `second` fails with a non-`AlreadyExists` error and `identity_at(dir, second)` also fails (`Unseen` look), `keep_second` at `place.rs:836` is called with `staged.identity.and(identity.ok())` = `None`, even when `staged.identity` is `Some` on a volume that keeps file identities. Later `Left::unstage` (`place.rs:1064-1069`) -> `unstage` (`src/os/files/removal.rs:288-307`) -> `still` (`removal.rs:86`) treats `identity: None` as wildcard and `remove_at` unlinks by name. Unit test `src/files/options.rs` `a_second_name_that_stays_is_told_and_removed_later` skips the replacement-preservation check (`records[0].remove()` must be false after swapping in `theirs`) specifically for `link_unanswered == Some(Unanswered::Unseen)`. Mitigating facts that keep this a bounded hypothesis rather than a confirmed finding: `second` lives in `staged.holder`, which on non-open volumes is a `0o700` private folder (or `0o700` `0o700`-checked destination folder for `stage_beside`, `place.rs:465-474`), so other UIDs cannot place a replacement file there; same-UID processes or the FUSE/network server itself could. Open-volume name-only removal is explicitly documented at `docs/API.md:1133`, and `docs/API.md:1129` says 'nothing that holds data of anyone else's is removed' before describing this second name. Next probe if resumed: add a scratch-only unit test through public `SaveOptions` + `remove_left()` with `MOUNT` mock (`swapped`/`link_unanswered=Unseen`/`trial_stays`) replacing `second` with another inode and observe whether `remove_left()` deletes it; candidate minimal fix is retrying `identity_at` or refusing removal when identity is unknown on non-open volumes (falling back to `staged.identity` only where shared-inode links apply).",
    "Bounded design point re-checked (`after_trial` in `src/files/options.rs:168-188`): on `Taken`, `may_be_named` is true and `after_trial` calls `remove_empty(&path)`, which unlinks `path` if it is an empty file (`src/files.rs:519-527`). `path` is `folder.join(staged_name())` (random 64-bit `.staging-` name) and `remove_empty` refuses non-empty files (`found.len() == 0` guard). Only an empty file another process placed at our fresh random name between `free_name` and link would be removed; `may_be_named` doc explicitly cites false `Taken` on network filesystems that made a name and lost the answer. Not filed as a finding (narrow race, non-empty data protected by `len()==0`, documented network-FS rationale); coordinator notes threat-model sensitivity if an adversary can predict `staged_name()` (uses per-call `RandomState::new()`, not predictable from PID alone).",
    "Rejected hypothesis verified clean against locked dependency source: wasm `heap::Typed` `Drop` (`src/protect/vec.rs:263-286`) truncates all elements and then calls `self.values.zeroize()`. It looked like an empty-Vec no-op, but locked `zeroize` 1.9.2 `impl Zeroize for Vec<Z>` (`zeroize/src/lib.rs:505-517`) calls `self.spare_capacity_mut().zeroize()` first, which at `len == 0` spans the entire allocation, then zeroes elements and clears. `from_vec` (`vec.rs:82-89`) likewise uses `Zeroizing<Vec>` after `Typed::append` set source len to 0, wiping whole spare capacity (`os/typed.rs:76-91` moves via `copy_nonoverlapping`). No residue defect there.",
    "Rejected/verified clean items from coordinator reading: `Reading::cleared_stack`/`stack_margin`/`dropped` (`src/input.rs:90-127`) use `bytes > LEAST` else `LEAST`, which sets exactly `LEAST` at `bytes == LEAST` (no sticky previous value — not an off-by-one). `Nfkd` (`src/nfkd.rs:67-143`) keeps no heap secret buffer (`spare` is a `Secret` wiped on drop), `order` counting array `at[256]` indexes `canonical_combining_class` (max 240 < 256), counting/writing `last`/`unordered` state machines match `reorders` so `expect` cannot fail, and runs inside `with_cleared_stack`. `Sequence::step` (`src/input.rs:437-478`) control-key arm intentionally breaks sequences and passes control key per `ControlKeys`. `Left::remove` `Ok(false)` not retried by `remove_listed` matches `docs/API.md:1133` ('by no later one') and `files.rs:484-488`.",
    "CI evidence on exact commit `8ef52aa` (GitHub Actions run 51842304652): all 12 jobs `completed`/`success`, every job's `head_sha` equals the audited commit. Counts in Target matrix and Checks come from ANSI-cleaned logs grouped by CI step (custom lines counted outside libtest `running`/`test result` blocks); nested child-process lines and focused reruns are NOT summed into a unique test total. Zero `FAILED` lines and zero non-`ok` libtest result blocks appear across all 12 job logs.",
    "CI checks that left something out or partially unverified are reported from their `not checked here` / `... ok, but not checked here:` lines (TARGETS.md requires listing them): Linux `checks` reported unavailable AVX-512 registers, logind sleep inhibitor absent (`logind gave no inhibitor of sleep... outside a login session`), 1 partial custom check in `Run the tests`, and `Run the worker tests with Yama's ptrace_scope at 0` had 1 partial-ok custom line (exit 0). Linux ARM64 had 1 partial custom check in `Run the tests` (`the second PID namespace was refused; nested lock ownership was not exercised`) and logind inhibitor absent on `--nocapture` KeepAwake run. macOS ARM64/Intel and iOS simulator reported SVE or AVX-512 register groups absent; iOS simulator also reported `a socket opened as a file: path must be shorter than SUN_LEN` (expected simulator path constraint). Android API 34 and 35 each reported 5 distinct permission/path omissions (`a pipe opened as a file: Permission denied`, `a file open in its private folder: Permission denied`, etc. — exact strings retained in `ci-step-summary.json` in local evidence). Windows MSVC (`0x105` worker shadow-stack policy `reported Confirmed`), Windows ARM64 (`0x1` pointer-auth policy `reported Confirmed`) and Windows GNU (parent `0x100`, worker `0x105` `reported Confirmed`) printed their CET/PAC policy lines. Open-volume runs on CI: Linux FAT32 `umask=0022`, FAT32 `umask=0077` and ntfs-3g NTFS = 3 libtest blocks totaling 21 passed (`7` per run, `0` ignored); `drive_taken_out` FAT32 = 2 libtest blocks (`1` passed each, `forget=no` and `forget=yes`); macOS FAT32+ExFAT = 4 blocks totaling 16 passed (7 `open_volume` + 1 `drive_taken_out` per filesystem); Windows FAT32+ExFAT = 4 blocks per job with exact `passed/failed/ignored` counts `1/0/0, 5/0/0, 1/0/0, 5/0/0` (`open_volume` 5 and `drive_taken_out` 1 per filesystem, 0 ignored). exFAT on Linux is not run by any CI job (`TARGETS.md:44`).",
    "Two prior findings remain status `fixed` without native real-mount verification in the version register at this commit and are carried (not renumbered or reissued) in JSON `register` and `remediation`: `AUD-082-FUN001` (macOS SMB share whose server offers no full flush) and `AUD-082-FUN009` (sshfs mount numbering each name separately), fix `9b24d62...` folded in this history as `c1532b6`. Mock/unit coverage (`no_full_flush`, `own_numbers`, `link_unanswered`) and CI tests pass on `8ef52aa`, but a real Mac SMB server without full flush and a real sshfs mount have not verified them.",
    "Harness mistakes and execution adjustments kept visible (not counted as product defects or passes): (1) initial `notices` command exited 1 due to a bash quoting mistake in my inline `bash -c` script (`Invalid environment variable name...`), receipt `notices` exit 1 preserved in evidence; `notices` check was then implemented exactly in stdlib Python `notices_check.py` and passed as `notices-verify` (exit 0), and committed `static.sh` now calls `notices_check.py`. (2) `lints-beyond-x86_64-unknown-linux-gnu` (non-enforced informational lints) was in flight when the run was stopped: it has a `.log` without `.command.json` and no exit code and is not counted as passed. (3) During early static runs thermal pauses were active per CORE-53 (`fmt` 11s, `fmt-fuzz` 81.8s with 0 recorded thermal pauses in receipt, `dprint-0.67.1` 25.7s). At 20:47 UTC thermal pauses were disabled for subsequent KIMI-AUD-085 jobs (`run-capped --no-guard`, no SIGSTOP pauses, no temperature admission gate), retaining memory ceilings, timeouts and temperature sampling; only later static commands (`clippy-fuzz` etc.) ran under `--no-guard` before the run was stopped. Thermal pause history per command is in each `.command.json` (`thermalPauses`, `peakTempC`, `previousAttempts`). (4) The first background launch attempt exited 127 immediately because of an unused placeholder `exec bash docs_placeholder` in the wrapper command before `run-v2.sh` started; it executed zero audit commands and the clean `run-v2.sh` was launched immediately after. (5) Three read-only sub-reviewers (`kimi-code/k3.2-flash`, effort `max`) ran ~13 minutes and were stopped without final reports; only partial leads from their working logs were used as hints, and only candidates independently verified by the coordinator against `8ef52aa` source are in `findings`.",
    "Concurrent repository movement after snapshot baseline (not part of reviewed commit): during report generation at about 20:58-20:59 UTC an external session committed follow-up fixup/record commits on local branch `main` on top of `8ef52aa` (`82cf16a`, `0d7c60c`, `fb94dfe` and `887c489`, moving local `HEAD` from `8ef52aa` to `887c4898a76abb503559f07957fd838b2d9364ad` while `origin/main` remained `8ef52aa`). That external commit also recorded concurrent audits `AUD-084` (documentation review, verdict `NOT RECORDED`, no findings filed) and `AUD-086` (9 findings on `8ef52aa`, all recorded `fixed` with verification under way) and included the `KIMI-AUD-085` index row in `docs/audits/README.md`; KIMI created no commit, tag, rebase or stage operation. Later commits are outside the reviewed snapshot `8ef52aa` and no finding of this report was marked `fixed` or `verified` because of them. Cross-check against the 9 `AUD-086` finding titles/evidence: none shares a root cause with the 5 `AUD-085` findings (nearest neighbours are `AUD-086-BLD001` on the independent editor fuzz model and rxvt `$` and `AUD-086-DOC004` on Ctrl+Break wait doc wording in `input/whole.rs` — distinct from `Sequence::step` production filtering or `console_unit` last-error handling). `887c489` also touches `docs/audits/TARGETS.md` and `fuzz/fuzz_targets/mappings.rs` (related to `AUD-085-DOC001`), unverified by this stopped audit.",
    "Formatting binary version difference outside repository CI: workspace `AGENTS.md` names dprint 0.63.0 while `.github/workflows/ci.yml` pins `DPRINT: 0.67.1` with SHA-256. Both binaries were run on the exact snapshot (`dprint-0.67.1` and `dprint-0.63.0` receipts, both exit 0) because `dprint.json` pins plugin versions and hashes. Recorded as a workspace tooling-version note, not a repository finding.",
]

LIMITATIONS = [
    "Audit was stopped early before its release/completion criteria were met; verdict is `STOPPED` (`AUDIT_STANDARD.md`). It is NOT a PASS, INCOMPLETE release acceptance, or security certification, and proves no absence of vulnerabilities.",
    "Local host `cargo test` (debug, release, `--all-features`), focused `nfkd` and `fault-injection` doc runs, prlimit lock-limit matrix, `keep` limits, userns/`named-*` runs, non-UTF-8 executable path runs and local `abort_on_panic` binary build/run did NOT execute locally (0 local test suites started). Native CI `Run the tests` and focused CI steps on exact commit `8ef52aa` are credited separately in Target matrix, never attributed to local execution.",
    "Fuzzing executed **0 of 15 targets** (0 seconds of fuzz campaigns in this audit), despite the ordinary-audit 30 s per-target budget and the user's cap of at most 30 s. Local corpus minimization (`cmin`) also ran 0 times. `cargo fuzz` build never started. No fuzz run on commit `8ef52aa` exists in GitHub Actions either (`fuzz.yml` latest run is tag `v0.5.0` on commit `af9e0ff` for 30 minutes per target, conclusion `success` — a different snapshot, recorded as provenance only and never credited to `8ef52aa`; `release.yml` latest runs are also on tag `v0.5.0` `af9e0ff`).",
    "Miri ran 0 times on host, i686 or s390x; AddressSanitizer host suite ran 0 times; ThreadSanitizer and `cargo careful` were not run. `cargo deny` and `cargo audit` ran 0 times on root/fuzz/wasm lockfiles; `cargo semver-checks` and `cargo package` (and archive reproducibility byte comparison) were not run.",
    "Selected V3 deep checks (`SEC-011/012` machine code/MIR/IR, `SEC-013` timing and Memcheck, `API-006` release panics and panic-abort tests, `API-007` stack sizes, `API-008` GlobalAlloc failure, `ARC-005` bounded mutation, `ARC-006` units table, `FUN-008` official Unicode 18 NFKD vector replay, `BLD-010` tool-based lockfile agreement/semver) were prepared for scope but executed 0 times (`not-run`). Fuzz corpus coverage measurement (`CHECK-BLD-008`) is intentionally excluded by V2 (`FULL_AUDIT_GUIDE_V2.md:608`) and `audits.instructions.md:25` outside a V3 major-release audit.",
    "Three parallel read-only sub-reviews were stopped after ~13 minutes without final reports. Unreviewed or partly reviewed areas remain substantial: complete worker IPC holder/DACL lifecycle on Windows and Unix, full seccomp BPF table/branch proof by coordinator, complete Landlock/isolation-step window walk, full terminal escape/screen/abort handler proof across macOS/Windows/Linux, full `/proc/swaps`/cgroup/smaps parsing review, and full CORE-* rule-by-rule manual review across all files. Native CI green on exact commit mitigates build/test gate risk only, not unreviewed logic.",
    "Two earlier findings (`AUD-082-FUN001`, `AUD-082-FUN009`) remain `fixed` without real macOS SMB / sshfs mount verification, and `TARGETS.md` permanent gaps (ARM64 Android and iOS device runs without runners, real Windows sign-out/shutdown, real screen capture of excluded window, macOS ACL/non-UTF8 name probe gaps listed in `TARGETS.md:85`, exFAT on Linux run by no job, Intel macOS runner availability) still stand.",
    "`audit-report-rust.schema.json` cannot validate a truthful `STOPPED` round (its `verdict` enum is `PASS`/`INCOMPLETE`/`FAIL` and its conditional rules tie missing required matrix results and open release-blocking findings to `FAIL`/`INCOMPLETE`). This record therefore validates against `audit-version.schema.json` (version envelope) and `audit-report.schema.json` (shared round envelope), and records the exact Rust-profile validation errors unedited in `report-validation.json` rather than relabeling the stopped audit as `FAIL`/`PASS` to please an enum.",
]

REMEDIATION = []
for f in FINDINGS:
    REMEDIATION.append(
        {
            "id": f["id"],
            "status": "open",
            "fixCommit": None,
            "verificationCommit": None,
            "evidence": f"Open finding of stopped audit KIMI-AUD-085 at commit `{B}`. See finding body for source trace, minimal fix and required regression checks (native Windows verification still required for Windows findings).",
        }
    )
for pf in prior_fixed:
    REMEDIATION.append(
        {
            "id": pf["id"],
            "status": "fixed",
            "fixCommit": f"{pf['fixCommits'][0]} (folded into history as `c1532b6` in `{B}` tree)",
            "verificationCommit": None,
            "evidence": f"Carried unchanged from `docs/audits/json/0.5.0.json` register (`AUD-082`, status `fixed`). Fix code and mock tests present in `{B}` and green in CI run 51842304652; still needs native real-mount run (macOS SMB without full flush for FUN001; sshfs for FUN009) on or after its fix revision to reach `verified`.",
        }
    )

REGISTER = []
for f in FINDINGS:
    REGISTER.append(
        {
            "id": f["id"],
            "severity": f["severity"],
            "status": f["status"],
            "title": f["title"],
            "foundIn": {"auditId": "AUD-085", "commit": B},
            "fixCommits": [],
            "verificationCommit": None,
            "evidence": f"Open in KIMI-AUD-085 (`KIMI-0.5.0-aud085.md#aud-085`); source-verified at `{B}` ({f['severity']}, releaseBlocking={str(f['releaseBlocking']).lower()}).",
        }
    )
REGISTER.extend(prior_fixed)

SNAPSHOT = {
    "commit": B,
    "commitComplete": True,
    "tree": TREE,
    "branch": "main",
    "remoteHeadAtCheck": "8ef52aa1d7fef64f19c374b7750620205991fa0c",
    "sourceFingerprint": FINGERPRINT,
    "productHash": FINGERPRINT,
    "tagV050Commit": TAG_COMMIT,
    "commitAndTagSignatures": "Verified with `git -c gpg.ssh.allowedSignersFile=<temp file with ~/.ssh/hobby-eng_signing.pub>` `verify-commit 8ef52aa...` and `verify-tag v0.5.0`, both exit 0: Good \"git\" signature for hobby-eng with ED25519 key SHA256:lDODtP3Ip3KLwvWPChsX3XL4jKpw1sp6WhcmQuLBeko. Default `gpg.ssh.allowedSignersFile` is not configured in repo, so explicit temporary allowed-signers file was used.",
    "workingTree": {
        "mainCheckoutHead": B,
        "mainCheckoutDirtyFromOtherReviewers": "Main checkout working tree had ~28 uncommitted product/doc/config files modified by other concurrent reviewer/remediation agents during the audit (and HEAD stayed 8ef52aa). Those edits are NOT part of this audit.",
        "commandSnapshot": "All KIMI commands ran in a `git archive 8ef52aa` extraction (449 tracked files, no `.git`) under workspace `tmp/kimi-aud085/src`, verified byte-for-byte equal to `git show 8ef52aa:<path>` before runs and SHA-256 re-verified unchanged after stop (`integrity-final.json`, 0 extra/missing/changed).",
        "buildDirectories": "External CARGO_TARGET_DIR directories under workspace `tmp/kimi-aud085-work`, deleted after processes were stopped. No product files were modified and no commits created.",
    },
}

SCOPE = {
    "auditModel": "FULL_AUDIT_GUIDE_V2.md (40 CHECK-* IDs, section 17 for Rust crate and all targets)",
    "kindAndPhase": "ordinary audit, releasePhase null (matches recent post-release full audits of this repository; ordinary fuzz budget in TARGETS.md is 30 s per target).",
    "selectedV3Scope": "Selected V3 deep checks listed in `selectedV3Checks` (prepared scopes, all `not-run` after early stop). Full V3, `auditDepth: major`, `deepChecks` and `audit-report-major.schema.json` are NOT used. `CHECK-BLD-008` fuzz coverage excluded per V2 line 608 and `audits.instructions.md:25`.",
    "fuzzBudget": {"perTargetSeconds": 30, "innerLibFuzzerSeconds": 27, "sigintAtSeconds": 29, "sigkillAtSeconds": 30, "executedTargets": 0},
    "outOfScopeOrNotExecuted": [
        "Execution stages after static (host/i686/wasm/Wine tests, 15-target fuzzing, supply-chain audit/semver/package, Miri, ASan)",
        "All selected V3 execution stages",
        "Full manual source coverage of every line of all 214 `.rs` files (partial coverage detailed in `limitations` and coverage ledger)",
        "Musl, big-endian runtime Linux (s390x planned for Miri only) and WASI: `TARGETS.md:26` states crate supports glibc Linux only",
        "Paid GitHub Actions dispatches: none dispatched or re-run; only read-only GitHub API reads of existing run 51842304652 and workflow run lists",
    ],
    "reviewerPhases": [
        {"phase": "Coordinator source review, environment/snapshot/CI/signature/hash setup, check runner and partial execution, finding verification and report", "model": "kimi-code/k3.1-pro", "reasoningEffort": "high"},
        {"phase": "Independent read-only review: files/saves/folders across OSes (stopped at ~13 min without final report; leads independently filtered by coordinator)", "model": "kimi-code/k3.2-flash", "reasoningEffort": "max"},
        {"phase": "Independent read-only review: memory/buffers/stack/input/signals/terminal/swap (stopped at ~13 min without final report; leads independently filtered by coordinator)", "model": "kimi-code/k3.2-flash", "reasoningEffort": "max"},
        {"phase": "Independent read-only review: worker/IPC/seccomp/Landlock/fuzz/wasm/CI/docs (stopped at ~13 min without final report; leads independently filtered by coordinator)", "model": "kimi-code/k3.2-flash", "reasoningEffort": "max"},
    ],
    "environment": {
        "os": "Linux x86-64 host (Ubuntu; kernel and exact `rustc -vV` recorded in `environment.log` local evidence)",
        "pageSizeBytes": 4096,
        "toolchains": "Rust 1.100.1 (`rust-toolchain.toml`), MSRV checked with 1.100.0 toolchain, nightly tools pinned to `nightly-2026-12-19` where scripts prepared to use them (fuzz build/Miri never reached)",
        "cargoToolsPresent": "cargo-fuzz 0.13.2, Miri component on nightly-2026-12-19, llvm-tools on 1.100.1, cargo-zigbuild with zig 0.17.1, cargo-mutants 27.1.0, cargo-deny, cargo-audit, cargo-semver-checks, Valgrind 3.26.0, Node v26.15.0 locally (CI wasm pins 26.15.1), Python 3.14",
        "resourceNote": "Commands ran under CORE-53 admission/thermal rules initially and with thermal pauses disabled (`run-capped --no-guard`, memory ceilings retained) after 20:47 UTC; other agents ran heavy builds on the same laptop concurrently, and per-command peak temperature/min MemAvailable are recorded in each `.command.json` (local evidence).",
    },
}

ROUND = {
    "schemaVersion": 1,
    "auditId": "AUD-085",
    "auditNumber": 85,
    "date": completion_date,
    "title": "KIMI V2 audit of secret-protection-core 0.5.0 at 8ef52aa (stopped early)",
    "reviewer": {
        "name": "KIMI AI reviewer (coordinator; three read-only sub-reviews stopped early)",
        "model": "kimi-code/k3.1-pro",
        "reasoningEffort": "high",
    },
    "snapshot": SNAPSHOT,
    "scope": SCOPE,
    "checks": CHECKS,
    "findings": FINDINGS,
    "observations": [],
    "informationalObservations": OBS_EXTRA,
    "remediation": REMEDIATION,
    "limitations": LIMITATIONS,
    "procedureHashes": procedure_hashes,
    "grants": [{"grant": g[0], "location": g[1], "purpose": g[2], "admits": g[3], "narrowestForm": g[4], "whyNoNarrower": g[5], "order": g[6], "findingId": g[7]} for g in GRANTS],
    "verdict": "STOPPED",
    "auditKind": "ordinary",
    "releasePhase": None,
    "targetMatrix": TARGET_MATRIX,
    "selectedV3Checks": SELECTED_V3,
    "executionEvidence": EXEC_EVIDENCE,
}

VERSION_DOC = {
    "schemaVersion": 1,
    "version": "0.5.0",
    "releaseCommit": TAG_COMMIT,
    "rounds": [ROUND],
    "register": REGISTER,
}


def cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def md_list(items):
    return "\n".join(f"- {item}" for item in items)


def render_md():
    L = []
    a = L.append
    a("# secret-protection-core 0.5.0 — KIMI audits")
    a("")
    a(f"Standalone KIMI-prefixed audit record for `KIMI-AUD-085` (JSON `auditId` `AUD-085`, finding IDs `AUD-085-*`). It is kept in its own pair (`KIMI-0.5.0-aud085.md` and `json/KIMI-0.5.0-aud085.json`) so that concurrent auditors editing [0.5.0](0.5.0.md) and [the version JSON](json/0.5.0.json) do not overwrite each other. Targets and rules are in [TARGETS.md](TARGETS.md); rerunnable harness scripts are in [harnesses/0.5.0/KIMI-AUD-085/](harnesses/0.5.0/KIMI-AUD-085/README.md).")
    a("")
    a("## Audits")
    a("")
    a("| Audit | Completed (UTC) | Reviewed commit | Audit verdict | Findings in this record |")
    a("| --- | --- | --- | --- | --- |")
    a(f"| [KIMI-AUD-085](#aud-085) | {completion_date} | `8ef52aa` | STOPPED | 5 open new findings (2 Medium, 3 Low), all from source review; audit stopped before local tests, fuzzing, Miri and ASan |")
    a("")
    a("## Findings register")
    a("")
    a("This standalone record's register holds the 5 new open findings of `KIMI-AUD-085` and carries verbatim the 2 prior `fixed` entries still unverified on native mounts from the version register (`AUD-082`). It does not duplicate the full 290-row historical register of [0.5.0.md](0.5.0.md), which remains authoritative for older findings.")
    a("")
    a("| Finding ID | Severity | Status | Release blocking | Title | Found in |")
    a("| --- | --- | --- | --- | --- | --- |")
    for r in REGISTER:
        sev = r["severity"]
        rb = "yes" if (r["id"] in {f["id"] for f in FINDINGS} and next(f for f in FINDINGS if f["id"] == r["id"])["releaseBlocking"]) else "no"
        found = f"{r['foundIn']['auditId']} `{r['foundIn']['commit'][:7]}`"
        a(f"| {r['id']} | {sev} | {r['status']} | {rb} | {cell(r['title'])} | {found} |")
    a("")
    a('<a id="aud-085"></a>')
    a("")
    a(f"## KIMI-AUD-085 — {completion_date} — `8ef52aa` — STOPPED")
    a("")
    a("### Release decision")
    a("")
    a("**STOPPED** (audit kind: `ordinary`, `releasePhase`: `null`), stopped early before execution stages. This is **not** release acceptance and not an `INCOMPLETE` or `FAIL` release-audit verdict: the audit did not finish executing its V2 checks on its candidate snapshot.")
    a("")
    a("Why it is stopped, and what remains:")
    a("")
    a("- **New open release-blocking findings:** `AUD-085-API001` (medium `API`) and `AUD-085-FUN001` (medium `FUN`), both on Windows, both source-verified with native Windows runtime regression still pending. Both must be fixed and verified before any release claim regardless of verdict naming.")
    a("- **Fuzzing: 0 of 15 targets executed** (30 s budget per target never used; `-max_total_time=27` under `timeout -k 1 -s INT 29` never reached). To obtain: run `fuzz-campaign.sh` on a clean extraction of the reviewed (or fixed) commit with `SNAPSHOT` and `EVIDENCE` set; only exit 0 with `runs > 0` and wall time <= 30 s counts clean, and no fuzz run on `8ef52aa` exists on GitHub either (`fuzz.yml` last ran on tag `v0.5.0` at `af9e0ff`, a different commit).")
    a("- **Local tests: 0 local test suites executed.** Host debug/release/all-features tests, i686 native tests, wasm in local Node, prlimit/userns cases and local abort-example build were never started. To obtain: run `tests.sh` in this harness on a clean checkout. Exact-commit GitHub Actions CI run [51842304652](https://github.com/hobby-eng/secret-protection-core/actions/runs/51842304652) **did** pass all 12 jobs on `8ef52aa` and is credited as CI evidence only.")
    a("- **Miri, ASan and supply-chain audits:** 0 Miri runs, 0 ASan runs, 0 `cargo audit`/`cargo deny` runs. To obtain: run `miri.sh`, `asan.sh` and `supply.sh` on a clean checkout of the commit under test.")
    a("- **Selected V3 checks:** all 10 selected deep checks are `not-run` (details under [Selected V3 checks](#selected-v3-checks)). They are optional context for V2 and their absence alone does not create a V2 finding; `CHECK-BLD-008` coverage was excluded by rule.")
    a("")
    a("### Record metadata")
    a("")
    a(f"- **Audit number:** 85 (report label `KIMI-AUD-085`; JSON `auditId` `AUD-085`).")
    a(f"- **Completed (UTC):** {completion_date} (stopped and report generated at {completion_ts}).")
    a("- **Reviewer:** KIMI AI reviewer (coordinator with three read-only review subagents, stopped early).")
    a("- **Model:** `kimi-code/k3.1-pro` (exact `model` `k3.1-pro`, from retained session `profile.bind`/`llm.request` metadata).")
    a("- **Reasoning effort:** `high` (from retained session metadata).")
    a("- **Reviewer phases:** coordinator `kimi-code/k3.1-pro` / effort `high` for snapshot capture, runner execution, CI/signature/hash checks, coordinator source review, candidate challenge and report; three read-only sub-reviewers on disjoint scopes (files/saves/folders; memory/stack/input/signals/terminal/swap; worker/IPC/seccomp/fuzz/wasm/CI/docs), each `kimi-code/k3.2-flash` / effort `max`, ran ~13 minutes and were stopped without final reports (their partial leads were treated only as hints and never as independent verification).")
    a(f"- **Reviewed commit:** `{B}` (full 40 hex characters; tree `{TREE}`).")
    a(f"- **Commit and tag signatures:** both verified Good SSH signatures (`ED25519` key fingerprint `SHA256:lDODtP3Ip3KLwvWPChsX3XL4jKpw1sp6WhcmQuLBeko`) using an explicit temporary `allowedSignersFile` containing `hobby-eng_signing.pub` (repo default `gpg.ssh.allowedSignersFile` is unset); tag `v0.5.0` is annotated and points to `{TAG_COMMIT}`.")
    a("- **Working tree:** main checkout stayed at HEAD `8ef52aa` but carried ~28 files with uncommitted edits by other concurrent reviewers; to isolate the exact snapshot, all audit commands ran in a `git archive 8ef52aa` extraction (449 files, verified byte-identical) under workspace `tmp/kimi-aud085/src` with external Cargo target dirs. At stop all 449 snapshot files still matched commit hashes and had zero extra files (`integrity-final.json` local).")
    a(f"- **Source fingerprint:** `{FINGERPRINT}` (SHA-256 over sorted `mode gitBlob sha256 path` lines of all 449 commit files, all also verified on disk).")
    a(f"- **Artifacts:** no local release test artifacts or package archives were produced for review (tests/package stages not reached); CI artifacts were not downloaded or attested for `8ef52aa` (no tag). Full procedure file hashes follow.")
    a("- **Procedure:** hashes below (`FULL_AUDIT_GUIDE_V2.md` and Rust profile are the audit model; `FULL_AUDIT_GUIDE_V3.md` hash recorded because selected V3 check scopes were derived from it; `audit-report-major.schema.json` not used).")
    a("")
    a("| Procedure file | SHA-256 |")
    a("| --- | --- |")
    for k, v in procedure_hashes.items():
        a(f"| `{k}` | `{v}` |")
    a("")
    a("### Review evidence")
    a("")
    a("#### Scope and methodology")
    a("")
    a(f"- Model: `FULL_AUDIT_GUIDE_V2.md` (all 40 `CHECK-*` IDs in ledger, section 17 target matrix) with `auditKind` `ordinary` (matching recent post-release full audits of this repository; `TARGETS.md` sets 30 s per fuzz target for an ordinary audit). `releasePhase` is `null`.")
    a("- Snapshot: exact commit `8ef52aa` extracted via `git archive` into workspace `tmp/` because other reviewers were actively editing `src/`, `docs/` and `.github/` files in the main checkout during this session. All 449 tracked files matched commit bytes before execution and were unchanged with no extra files at stop. No production code, fixtures, lockfiles, workflows or other agents' audit files were modified.")
    a("- Execution model: each Cargo command ran through `run-capped` via `record.py`, writing `<name>.log` and `<name>.command.json` (exact command, UTC start/end, duration, exit code, log SHA-256, peak temperature, min MemAvailable, thermal pauses, previous retry attempts). Direct binary runs were prepared with `--no-run-capped` to avoid an outer cgroup `memory.max` distorting limit tests. Receipts and logs are local, git-ignored evidence (`docs/audits/KIMI-AUD-085-evidence/`, not committed).")
    a("- CI evidence: read-only GitHub API queries found existing workflow run `51842304652` (event `push`, branch `main`) with `head_sha` equal to full commit `8ef52aa`, `status` `completed`, `conclusion` `success`. Job metadata and all 12 job logs were downloaded locally and parsed after stripping ANSI escape codes and timestamps. No paid workflows were dispatched or re-run.")
    a("- Finding standard: only defects independently traced by the coordinator in `8ef52aa` source against cited contracts are in `findings`. Two medium Windows findings were verified by source trace and OS contract behavior stated in the crate's own comments/docs, but **native Windows runtime reproduction has not been run** — each finding states that explicitly and names the required native test. Hypotheses that could not be confirmed without a probe are kept in Informational observations, never in `findings`. Prior verified register findings were treated as regression checklist items, not re-filed.")
    a("")
    a("#### Coverage ledger")
    a("")
    a("| Check ID | Check | Scope | Method | Outcome | Evidence / gap reason |")
    a("| --- | --- | --- | --- | --- | --- |")
    for c in CHECKS:
        title = next(p["title"] for p in plan if p["checkId"] == c["checkId"])
        a(f"| {c['checkId']} | {cell(title)} | {cell(c['scope'])} | {cell(c['method'])} | {c['outcome']} | {cell(c['evidence'])} |")
    a("")
    a("#### Target matrix")
    a("")
    a("All 14 rows of `TARGETS.md` are present. For an `ordinary` audit, `required` governs link and run for the rows V2 17.2 asks to run on native/CI runners and wasm; Clippy is required on every row and passed locally on all 14 triples (plus CI Clippy on its target set). `i686` is `required: false` (optional in `TARGETS.md` though an ordinary audit runs it — its link/run are `passed` from exact-commit CI `linux-32` even though local i686 tests were not run). Lint-only test rows (`armv5te`, `aarch64-linux-android`, `aarch64-apple-ios`) have `required: false` and `link`/`run` `not-run`.")
    a("")
    a("| Row key (package, target, profile, features, environment) | Required | Source revision | Clippy | Link | Run and runner | Checks / counts (not summed across overlapping steps) | Evidence or gap |")
    a("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in TARGET_MATRIX:
        rk = f"{r['package']} / `{r['target']}` / {r['profile']} / features: {r['features']} / {r['environment']}"
        req = "yes" if r["required"] else "no"
        runr = f"{r['run']} (`{r['runner']}`)" if r["runner"] else r["run"]
        a(f"| {cell(rk)} | {req} | `{B[:7]}` | {r['clippy']} | {r['link']} | {runr} | {cell(r['checks'])} | {cell(r['evidence'])} |")
    a("")
    a("#### Selected V3 checks")
    a("")
    a("Per the requested scope (V2 plus only checks from V3 that are genuinely useful), these ten V3 checks were selected with concrete scopes below and **none executed before the early stop** (`outcome` `not-run`). Full V3 (55 checks, `auditDepth: \"major\"`, `deepChecks` and `audit-report-major.schema.json`) is not used, and their non-execution does not change the V2 `STOPPED` verdict (it is listed in limitations). `CHECK-BLD-008` (fuzz coverage) is excluded by `FULL_AUDIT_GUIDE_V2.md:608` and `audits.instructions.md:25` outside a V3 major-release audit. `CHECK-BLD-009` (Kani) was not selected (needs new proof harnesses/time disproportionate to this V2 request). `CHECK-FUN-010` has no hash/KDF/MAC/signature construction in this crate (`not-applicable` if assessed; not run).")
    a("")
    a("| Selected V3 check | Outcome | Planned scope | Evidence / reason |")
    a("| --- | --- | --- | --- |")
    for s in SELECTED_V3:
        a(f"| {s['checkId']} | {s['outcome']} | {cell(s['scope'])} | {cell(s['evidence'])} |")
    a("")
    a("#### Checks")
    a("")
    a("Local command receipts (all retained as `<name>.log` and `<name>.command.json` in local evidence `docs/audits/KIMI-AUD-085-evidence/`, not committed):")
    a("")
    a("| Local command / receipt name | Exit | Duration (s) | Log SHA-256 (short) / result |")
    a("| --- | --- | --- | --- |")
    for r in receipts_data["receipts"]:
        a(f"| `{r['name']}` | {r['exitCode']} | {r['durationSeconds']} | `{r['logSha256']}` |")
    a("")
    a(f"Summary of local receipts: **{receipts_data['receiptCount']} receipts, {receipts_data['exitZero']} with exit 0 and {len(receipts_data['nonZero'])} non-zero**. The single non-zero receipt is `notices` (exit 1), a harness shell-quoting error corrected by `notices-verify` (exit 0) and by updating `static.sh` to call `notices_check.py`. One additional non-enforced command `lints-beyond-x86_64-unknown-linux-gnu` was interrupted by the stop and left a `.log` with no `.command.json`/exit code — never counted as passed.")
    a("")
    a("Local V2 gate results achieved on exact `8ef52aa`:")
    a("")
    a("- Formatting: `cargo fmt --check` (root, `fuzz/Cargo.toml`, `wasm/Cargo.toml`) all exit 0; `dprint check` with both 0.67.1 (CI-pinned) and 0.63.0 (workspace AGENTS-named) exit 0. `dprint` run covers Markdown/JSON/TOML/YAML outside its excludes (`docs/audits/` is excluded by `dprint.json`, so this report pair is checked by generator consistency and links/schema validator instead).")
    a("- Clippy gates: host default (`clippy-host-default`) and `--all-features` (`clippy-host-all-features`) exit 0; `--all-features` cross Clippy for all 13 non-host `TARGETS.md` triples exit 0 (including `aarch64-unknown-linux-gnu` and `aarch64-pc-windows-msvc`); default-feature cross Clippy for all 10 `rust-toolchain.toml` triples exit 0; `clippy-fuzz` (`RUSTFLAGS=--cfg fuzzing --bins`) and `clippy-wasm` exit 0. That is 27 passing Clippy receipts total — local Clippy is green on every row of the target matrix.")
    a("- Rustdoc gates: `RUSTDOCFLAGS=\"-D warnings\" cargo doc --locked --no-deps --all-features` on host and all 13 other `TARGETS.md` triples — 14 receipts, all exit 0.")
    a("- MSRV and features: `cargo +1.100.0 check --locked --all-targets --all-features` (`msrv-1.100.0`) exit 0; 9 feature-composition `cargo check --locked --lib` combinations (`--no-default-features`, `nfkd`, `fault-injection`) across host, i686 and wasm32 all exit 0.")
    a("- Notices and workflow pins: `notices-verify` (`THIRD_PARTY_NOTICES.md` vs `cargo tree --locked --all-features --target all --edges normal,build` check) exit 0; `action-pins` exit 0.")
    a("- Exact commit CI run 51842304652: **12 of 12 jobs `success`**, every job `head_sha == 8ef52aa...`, attempt 1. Local host tests/fuzz/Miri/ASan/supply checks were not run (0 executions); see Release decision for exact commands to run them.")
    a("")
    a("CI steps that ran tests on exact commit `8ef52aa` (ANSI-stripped log-line counts per step; custom lines counted outside libtest `running`/`test result` blocks; nested child output and separate steps not added into a unique grand total):")
    a("")
    a("| CI job (id, conclusion) | Step | Libtest blocks and p/f/i | Non-libtest `... ok` / partial-ok / ignored / FAILED lines |")
    a("| --- | --- | --- | --- |")
    for name, jv in ci_steps.items():
        for step, sv in jv["steps"].items():
            a(f"| `{cell(name)}` ({jv['jobId']}, {jv['conclusion']}) | {cell(step)} | {sv['libBlocks']} blocks; {sv['libPassed']}/{sv['libFailed']}/{sv['libIgnored']} | {sv['customOk']} / {sv['customPart']} / {sv['customIgnored']} / {sv['customFailed']} |")
    a("")
    a("CI volume tests specifically (exact libtest result blocks in those steps): Linux `checks` step `Save on a FAT32 and an NTFS volume` has 3 blocks summing to 21 passed, 0 failed, 0 ignored (three 7-test runs: FAT32 `umask=0022`, FAT32 `umask=0077`, ntfs-3g NTFS — `7` per volume, none ignored); `Take a FAT32 volume away during saves` has 2 blocks (`1` passed, `0` ignored each — `forget=no` and `forget=yes`); macOS `Save on FAT32 and exFAT volumes` on both `macos-latest` and `macos-15-intel` has 4 blocks with per-block counts `1/0/0, 7/0/0, 1/0/0, 7/0/0` (`open_volume` 7 and `drive_taken_out` 1 for FAT32, and the same for exFAT, 0 ignored); Windows `Save on FAT32 and exFAT volumes` on MSVC, ARM64 MSVC and GNU has 4 blocks each with `1/0/0, 5/0/0, 1/0/0, 5/0/0` (`open_volume` 5 and `drive_taken_out` 1 for FAT32, and the same for exFAT, 0 ignored — matches the 5 Windows `open_volume` tests in `TARGETS.md:44`). exFAT on Linux is run by no CI job (`TARGETS.md:44`). Ordinary `Run the tests` in `checks` shows `open_volume` `0 passed, 7 ignored` and `drive_taken_out` `0 passed, 1 ignored` because they need a real volume/env and are then executed explicitly in the volume steps above (`open_volume` 7/7 per Linux run). All libtest `failed` counts and custom `FAILED` line counts are 0 in every CI step of all 12 jobs.")
    a("")
    a("#### Grants and mechanisms")
    a("")
    a("Scope note: the list below records the grants and mechanisms traced during this stopped review, including grants found narrow and bounded ones, plus CI tokens, artifacts and permissions. A complete CHECK-SEC-008 walk of every grant in final artifacts and isolation-order windows was not finished before stop; rows whose order analysis is incomplete say so explicitly instead of claiming clearance. `findingId` is `null` where no new confirmed finding attaches to that grant (all 5 new findings attach to API/path/input/registry/fuzz/doc logic rather than a grant window).")
    a("")
    a("| Grant or mechanism | Location | Purpose | Admits beyond its purpose | Narrowest form that would serve / why no narrower | Order of steps | Finding |")
    a("| --- | --- | --- | --- | --- | --- | --- |")
    for g in ROUND["grants"]:
        a(f"| {cell(g['grant'])} | {cell(g['location'])} | {cell(g['purpose'])} | {cell(g['admits'])} | {cell(g['narrowestForm'])} / {cell(g['whyNoNarrower'])} | {cell(g['order'])} | {g['findingId'] or 'none'} |")
    a("")
    a("#### Findings")
    a("")
    for f in FINDINGS:
        a(f"#### {f['id']} — {f['severity'].capitalize()} — {f['title']}")
        a("")
        a(f"- **Category:** {f['category']}.")
        a(f"- **Severity:** {f['severity']}.")
        a(f"- **Status:** {f['status']}.")
        a(f"- **Release blocking:** {'true' if f['releaseBlocking'] else 'false'}; {f['releaseBlockingReason']}")
        a(f"- **Affected files and builds:** {f['affectedTargets']}. Reviewed snapshot `{B}`.")
        a(f"- **Reproduction:** {f['reproduction']}")
        a(f"- **Expected behavior:** {f['expected']}")
        a(f"- **Observed behavior:** {f['observed']}")
        a(f"- **Impact:** {f['impact']}")
        a(f"- **Evidence:** {f['evidence']}")
        a(f"- **Recommended fix:** {f['recommendedFix']}")
        a(f"- **Required verification:** {f['requiredVerification']}")
        a("")
    a("#### Remediation and follow-up")
    a("")
    a("| Finding ID | Status | Fix commit | Verification commit | Evidence |")
    a("| --- | --- | --- | --- | --- |")
    for r in REMEDIATION:
        a(f"| {r['id']} | {r['status']} | {cell(r['fixCommit'] or 'Not fixed')} | {cell(r['verificationCommit'] or 'Not run')} | {cell(r['evidence'])} |")
    a("")
    a("#### Informational observations and recommendations")
    a("")
    a(md_list(OBS_EXTRA))
    a("")
    a("#### Assessment and limitations")
    a("")
    a("What this stopped audit actually establishes:")
    a("")
    a("- The reviewed commit `8ef52aa` and tag `v0.5.0` carry valid SSH signatures for the owner's signing key, and the exact commit passed all 12 GitHub Actions CI jobs (native tests on Linux x86-64/ARM64, macOS ARM64/Intel, Windows MSVC/CET/GNU/ARM64, i686 Linux, Android API 34/35 emulators, iOS simulator, wasm in Node, strace terminal rule, FAT32/NTFS and `drive_taken_out` runs, hardened runtime jobs, abort-on-panic pty check, RustSec workflow not triggered on this push unless lockfiles changed — `audit.yml` paths filter applies).")
    a("- Locally on exact `8ef52aa`, all formatting, dprint (both binary versions), action-pin, notices, MSRV 1.100.0 check, feature-composition checks on 3 targets, rustdoc `-D warnings` for 14 triples and 27 Clippy commands (host default/all, cross default/all, fuzz and wasm harness) passed with exit 0.")
    a("- Static inventory found zero non-test `unsafe` blocks outside the `AGENTS.md` allowed modules/items and zero `CORE-15` 800-line file-limit breaches without a written `long:` exception; critical dependency `.crate` archives and extracted sources matched lockfile checksums/tarball bytes.")
    a("- Five concrete defects/mismatches are recorded from source review: 2 medium Windows correctness defects (file/folder names shortened below 247-unit non-verbatim path threshold; `console_unit` reading stale last error on 0-byte read causing `Interrupted`/EOF loop) and 3 Low items (wrong path suffix stripping on `ExistingPageFiles`; two `TARGETS.md` mismatches). None of the two medium findings has a runtime reproduction log from a Windows run yet; both have explicit native regression tests specified.")
    a("")
    a("Limitations and unexecuted scope:")
    a("")
    a(md_list(LIMITATIONS))
    a("")

    return "\n".join(L)


MD_OUT.write_text(render_md())
JSON_OUT.parent.mkdir(parents=True, exist_ok=True)
JSON_OUT.write_text(json.dumps(VERSION_DOC, indent=2, ensure_ascii=False) + "\n")
print("wrote:", MD_OUT.relative_to(REPO), JSON_OUT.relative_to(REPO))
print("checks:", len(CHECKS), "matrix rows:", len(TARGET_MATRIX), "findings:", len(FINDINGS), "register rows:", len(REGISTER), "remediation rows:", len(REMEDIATION), "grants:", len(ROUND["grants"]))
