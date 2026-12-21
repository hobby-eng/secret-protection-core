# secret-protection-core

[![CI](https://github.com/hobby-eng/secret-protection-core/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hobby-eng/secret-protection-core/actions/workflows/ci.yml)
[![RustSec audit](https://github.com/hobby-eng/secret-protection-core/actions/workflows/audit.yml/badge.svg)](https://github.com/hobby-eng/secret-protection-core/actions/workflows/audit.yml)
[![Build provenance: GitHub attestations](https://img.shields.io/badge/build%20provenance-GitHub%20attestations-2ea44f)](https://github.com/hobby-eng/secret-protection-core/attestations)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Release](https://img.shields.io/github/v/release/hobby-eng/secret-protection-core)](https://github.com/hobby-eng/secret-protection-core/releases)

`secret-protection-core` is a Rust library for protecting passwords, API tokens and private keys from exposure in swap files and crash dumps, and from other processes trying to read them from memory. An application can keep a secret in a protected buffer or run sensitive work in a separate process and require specific OS protections before sending it any data.

The crate requires Rust 1.100 or later. Add it from crates.io, or as a Git dependency pinned to a signed release tag; [Add the dependency](docs/API.md#add-the-dependency) shows both. See the [documentation index](docs/README.md).

| Section                                 | What it covers                                                |
| --------------------------------------- | ------------------------------------------------------------- |
| [Protected memory](#protected-memory)   | Buffers kept out of swap and crash dumps that wipe themselves |
| [Process isolation](#process-isolation) | Restrictions on the current process, and isolated workers     |
| [Platform support](#platform-support)   | What each system offers, and the tests behind it              |
| [Security reviews](#security-reviews)   | The audit reports and the fix history                         |
| [License](#license)                     | MIT or Apache-2.0                                             |

## Protected memory

If an application reads a 32-byte key from a file, it can read directly into a locked buffer. The caller receives the buffer and can pass `key.as_slice()` to the operation that needs the key.

```rust
use secret_protection_core::WorkArea;
use std::{error::Error, fs::File, io::Read, path::Path};

fn load_key(path: &Path) -> Result<WorkArea, Box<dyn Error>> {
    let mut key = WorkArea::locked(32)?;
    File::open(path)?.read_exact(key.as_mut_slice())?;
    Ok(key)
}
```

If the OS refuses the lock, `load_key` returns before opening the file. A short read returns an error. The buffer wipes its storage when dropped, including on a read error. The key file on disk has its own lifetime.

Use `WorkArea` for fixed-size data, `Secret` for input that grows up to a fixed capacity, such as a password, and `SecretVec` for values of another type, such as the numbers of words. Registered as the global allocator, `ZeroingAllocator` wipes every block the program frees, so the copies its dependencies make in ordinary memory go too. Locking keeps memory out of swap. If you also require dump exclusion or protection across a Unix fork, check those properties separately.

`ClosedSecret` asks the OS to make the buffer inaccessible between uses. If closure is required, check `is_closed()` before storing the secret and after each use. Windows unlocks a page it makes inaccessible, so there `ClosedSecret::locked` keeps the lock and leaves the pages open. On Unix and Windows, a computation can also run on a separate thread whose stack the library wipes after it exits, on Windows all but the margin above its end. On Unix, avoid forking while that stack is active, and leave previously borrowed secret bytes unused in a continuing child. Work on the calling thread can clear what it left on the stack: `with_cleared_stack` overwrites up to 128 KiB below the caller once the work returns or panics, `clear_stack` does the same on each thread of a pool, and `clear_stack_bytes` takes the depth from the program.

A buffer wipe cannot reach copies held by a text field, clipboard or caller-owned string. An abrupt process exit can skip the wipe entirely.

## Process isolation

On Linux, for example, a desktop application can keep its file picker and network connections in the main process while a worker checks a password. The parent can require the worker to block new sockets and refuse to open files for writing. If the library cannot confirm those restrictions for the whole worker process, startup fails before the parent sends the password. `Worker::start_within` and `Worker::call_within` give the start and each call a deadline, and `Worker::call_cancellable` lets a button's flag or Ctrl+C end a call: a cancel during the call gives the worker up, one already set keeps it.

To guard the current process, call `Isolation::enter_requiring` before reading a secret; a program with a window, whose dialogs, drops and clipboard the full isolation would shut, calls `Isolation::enter_for_window`. That keeps what it can of core dumps and of other programs of the user away from its memory, and says which of the two each system confirms: both on Android, and on macOS under the hardened runtime with library validation; core dumps alone on iOS; on Windows its error reports leave the heap out, but a window hook still loads another program's DLL into it, so the memory reads refused; on Linux neither, as the process stays dumpable for the desktop portal's file dialogs. It also says whether the program runs as root or administrator. The report records which restrictions the OS confirmed and whether each applies to the calling thread or the whole process. A process that already runs other threads can put the restrictions on all of them with `Options::all_threads` from Linux 7.0, and `Isolation::require_process_wide` refuses unless each required restriction reaches every thread. A socket opened before isolation can still be usable. A program that saves files after it has read a secret can make a new folder with `WritableFolder::create` and enter with `Isolation::enter_with_folders`. Where that reports `FolderWrites` confirmed, the program can make files there and, on Linux, nowhere else. On macOS nowhere else either as far as the sandbox rule holds, which names the folder's path: a folder moved away loses the grant and another put at its path gets it, which `is_private` rules out for other users, and where the sandbox compares names without regard to case, a sibling whose name differs only in case is covered too. On Windows, which grants by a low label, it can also write wherever a low label and the access list allow, such as the user's `LocalLow` folder. Descriptors opened before isolation stay usable; `OpenChannels::only` then checks that, as the calling thread sees it, no descriptor beyond the ones it names and no writable shared memory is still open.

A GUI can send individual keystrokes to a worker that holds the password in a `SecretLine`. The GUI sees each key event and needs only the character count back to draw the password field. On Linux and macOS, a worker on the terminal reads the terminal on its standard error, so the password bypasses the parent. The worker has no controlling terminal and so cannot type into the shell. There `read_hidden_line` reads the password with the echo off and restores the terminal after.

A program started by a shell can close the descriptors it inherited with `close_inherited` before anything else, and `unencrypted_swap` names the swap areas that could write its memory to a disk unencrypted, on macOS and Windows too, and `swap_forbidden` whether its control group lets it use no swap now. `displayable` writes, in outside text such as a file's name, each character that a terminal would act on, or that turns or hides text, as its code point, such as `\u{202e}`; `displayable_os` does the same for a name the system gives, such as a path, writing each byte that is not UTF-8 as `\x{ff}`; and `undisplayable` names those characters one at a time, for a prompt that echoes what is typed. On a terminal, `HiddenInput` hands a program's own line editor the keys with the echo off. `exclude_from_capture` asks Windows to leave a window that shows a secret out of screen captures and recordings; on macOS it only marks the window, as screen captures there take it from macOS 15 all the same. `PrivateScreen` asks the terminal for its alternate screen to show a recovered secret, and clears it when it is left, by its guard or its drop. From the program's signal handler, `restore_terminal_on_signal` puts the keyboard back and stops the screen's writes, and the program's ordinary code then leaves the screen; on Unix, `PrivateScreen::prepare` before isolation keeps a terminal descriptor for the screens entered after it. It cannot tell whether the terminal has an alternate screen: on one without, such as GNU Screen without `altscreen on`, what was shown stays in the scrollback, so show a secret only on a terminal known to have one.

## Platform support

| Platform                   | Available protections                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux                      | Secret memory or anonymous pages, process and thread restrictions, and a worker. Support depends on the kernel, architecture and host policy.                                                                                                                                                                                                                                                                                                                     |
| Android                    | Native memory buffers and restrictions on a dedicated native thread.                                                                                                                                                                                                                                                                                                                                                                                              |
| macOS                      | Native memory buffers, process dump controls, debugger restrictions, sandbox and worker; for a window, the protections it can keep, and a mark against screen captures that macOS does not keep to from version 15 on.                                                                                                                                                                                                                                            |
| iOS (device and simulator) | Native memory buffers and the process core-dump limit.                                                                                                                                                                                                                                                                                                                                                                                                            |
| Windows (x86-64 and ARM64) | Native buffers with working-set locking, exclusions from Windows Error Reporting, and an AppContainer worker without network capabilities, started with the processor's guard of return addresses (CET shadow stacks on x86-64, which a program linked with `/CETCOMPAT` has from its start, and pointer authentication on ARM64); for a window, its exclusion from screen captures and the protections it can keep, and the end of the session as a stop signal. |
| WebAssembly                | Fixed-capacity heap buffers that wipe their own storage on drop. The browser controls paging and process isolation.                                                                                                                                                                                                                                                                                                                                               |

CI runs the tests on Linux x86-64, Linux ARM64, macOS on Apple silicon and on Intel, Windows on x86-64 with the MSVC toolchain, linked with `/CETCOMPAT`, and the GNU toolchain and on ARM64, WebAssembly in Node, iOS in the simulator, and Android in an emulator of an x86-64 device, and a release waits for all of them. ARM64 Android and iOS devices are compiled and checked with Clippy: no runner runs them. The emulator's run shows Android's C library and kernel to a program of the shell user, not what an app's own filter and SELinux domain let it call, and the simulator's run shows iOS's libraries on the Mac's kernel; what the table says of an app on a device rests on those runs and on reading. CI also runs the tests on 32-bit x86 Linux (`i686`) and lints 32-bit ARM Linux, to catch errors of 32-bit sizes and of Linux without the seccomp filter; these two are tests, not supported platforms. The coverage measurement of the 0.4.1 source on 2026-12-07 ran 313 checks on Linux x86-64 and covered **90.74%** of the measured source lines (11,266 of 12,416). [Coverage report](docs/COVERAGE.md)

## Security reviews

AI reviewers cross-checked findings about memory protection and worker isolation across multiple revisions, then retested the fixes on the affected platforms. An independent human security audit is still outstanding. [Audit reports and fix history](https://github.com/hobby-eng/secret-protection-core/blob/main/docs/audits/README.md).

---

<a id="license"></a>
Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Dependency licenses are listed in the [third-party notices](THIRD_PARTY_NOTICES.md).
