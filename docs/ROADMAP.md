# Roadmap

What is planned, in rough order. Done items move to the [changelog](../CHANGELOG.md).

## 0.5.0

A program with a window on Windows or macOS cannot enter the full isolation: it would shut the
window's file dialogs, drops and clipboard. Such a window gets these protections of its own:

- Protections without the isolation, each read back: no core dumps (macOS `RLIMIT_CORE`; Windows
  error reports without the heap); no reading of the memory by other programs of the same user
  (Windows: a restrictive process access list and a debugger check; macOS: `PT_DENY_ATTACH` with
  the hardened-runtime signature check); and a refusal to run as root or administrator.
- Whether swap is encrypted, as a state a program can read: macOS `vm.swapusage`, Windows page-file
  encryption. Neither system can keep a whole process out of swap, so a program may accept
  encrypted swap where Linux has the no-swap scope; secrets stay in locked pages either way.
- A native check of the macOS sandbox's ban on new programs (`NoNewPrograms`), which reads `Unknown`
  today.
- Screen-capture exclusion for a window: `SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE`
  on Windows, `NSWindow.sharingType` set to none on macOS, reported with its limits.
- Windows end-of-session messages (`WM_QUERYENDSESSION`, `WM_ENDSESSION`), so that a protected
  process wipes its secrets and ends cleanly at sign-out or shutdown.

Other changes:

- `Options::limit_memory` takes a cap wider than `u16` MiB, about 64 GiB, for memory-hard work up
  to terabytes. The call's argument type changes.
- A worker call whose wait a cancel flag or Ctrl+C can end, ending the worker with its cleanup;
  today only a deadline ends it.
- On Windows, one outcome for the integrity level of the primary token and one for the threads'
  tokens, with a check of the threads that confirms in an ordinary process; today the two are one
  outcome, which reads `Unknown` where the threads cannot be listed.
- `WorkArea::wipe`, which zeroes the whole area in place between uses.
- A check that [the API description](API.md) names every public item.
- Proposed: a constant-time comparison of bytes (`equal_bytes`, on the `subtle` crate).

## Later

More platform tests on macOS and Windows, and runtime tests on Android and iOS.
