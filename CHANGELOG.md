# Changelog

## Unreleased

### New features

- **One clearing for many calls.** `with_cleared_stack_once` clears the stack once after a call made of others that use it too, and leaves it to strict work inside that.
- **Asking for strict work.** `strict_active` tells whether strict work runs on this thread, without memory from the heap, but for [a library loaded while the program runs](docs/API.md#strict-work) on Linux.

### Fixed

- **Saving to a Samba share set up for Macs.** With `SaveOptions::reserve_name`, a save from a Mac wrote the file or folder and still answered that another program had replaced it. It now answers `Ok`.
- **A full heap, once more.** `run_on_protected_stack` and `strict` on Windows, `spawn_on_protected_stack` everywhere, and on Android, macOS, iOS and Windows with the GNU toolchain also the calls that make a buffer or clear the stack, could end the program when the heap was full. They now come back, with an error where they give one.
- **Secret memory after a full heap.** On Linux, a program whose heap was full just as it made its first secret had no later one in the memory that Linux hides even from its own kernel. Now it has.
- **A writer that swaps its file.** The function that writes a file for `publish_new_file`, `publish_file` or `ReservedFile::fill` can put another open file in place of the one it was given. The save then flushed or emptied that other file instead of its own. Now it always works on its own.
- **Colours, asked in two ways.** On Unix, `ControlSequences` said that the controlling side of a pseudo-terminal carries out colours, and `terminal_acts_on_sequences` said that it does not. Both now say that it does not.
- **A key missed under load.** On Unix, `HiddenInput::key_within` could answer that no key came, although one was typed in time, when the system held the program up just then. The key was not lost, and the next call found it. It is found at once now.
- **A line of the isolation report.** On Linux and Android, `Isolation::measures` said of a program with several threads that the restrictions hold for the calling thread, also where they did not. It now says only that not every thread was shown to be isolated.
- **A folder that was refused.** `SaveOptions::make_folders` could answer `Ok` for a new folder that it had just refused, because others could read it, when that folder could not be removed again. It now answers the error.
- **One Ctrl+C for a command, not two.** On Unix, a stop signal that came just as `run_passing_stop_signals` had started its command could be sent to the command twice, which many programs take as an order to give up at once. It is sent once now.
- **Stray letters in a worker's colours.** `TerminalFilter` dropped only the start of the sequences that choose a character set, which many programs send with each colour, and showed the letter at their end, such as `B`. They are now dropped whole.
- **Reasons that were not known.** A save, a new private file or a new private folder that was refused said that the file system keeps no access rights, also where the program's umask was the reason. `stage_beside` said that others may change a folder that they could only read. A second `fill` said that the file exists, also after it was moved away. The messages now say only what was found.
- **A key waited for too long.** On Windows, `HiddenInput::key_within` could ask the system for a wait up to a millisecond longer than the time left. It no longer does.
- **Closing a console on Windows.** A program that cleans up when its console is closed has 4.5 s for it. The last wait could ask for up to 50 ms more. It no longer does.
- **The message of a failed save.** It said that nothing was saved, also where a network folder's answer was lost and the file may be there, or where a stop signal ended the save and part of it stayed. It now says that the save failed, and with `reserve_name` or a part left behind what may be there and where. Where the file was saved, it says of a leftover that it may stay, as it can be gone already.

## 0.5.0 (2026-12-26)

This release replaces the first 0.5.0, published on GitHub on 2026-12-22, under the same version and tag. The entries here say what changed since then; those of the first 0.5.0 follow below. If you have it, [get the new one](docs/API.md#add-the-dependency).

### New features

- **Saving to a USB stick.** [`SaveOptions`](docs/API.md#where-a-plain-save-is-refused) lets a program save to FAT32 and exFAT drives, which a plain save refuses because they keep no access rights. `Saved::is_private` tells you whether the file is the user's alone.
- **Saving where a plain save cannot.** `SaveOptions::reserve_name` saves where the file system cannot refuse a taken name by itself, such as FAT on macOS, and may then answer the new `PublishError::LeftReservation`. `stage_beside` saves in a granted folder on Linux 5.13 to 5.18. `make_folders` makes a folder and the missing ones above it.
- **Saving after isolation.** `SaveOptions::reserve_file` makes the file before the program isolates itself, and `ReservedFile::fill` writes it later. `SaveOptions::try_folder` checks in advance whether a save in a folder would work.
- **Opening a file someone named.** [`open_regular_file`](docs/API.md#open-an-ordinary-file) opens ordinary files only. It refuses a folder, a pipe or a device instead of waiting for it. `Secret::read_exact_from` then reads a file of known size into a single buffer, avoiding the extra allocation when `read_from` would need to grow its buffer.
- **Filling a granted folder.** `WritableFolder::fill` writes a whole set of files into a folder after isolation and tries to remove them if writing fails. Check `LeftCopy` for anything that may remain. `WritableFolder::remove` removes a folder that was not used. [Folders for writing](docs/API.md#grant-folders-for-writing)
- **Reading all of standard input.** [`StandardInput`](docs/API.md#the-whole-of-standard-input) reads a pipe, a file or a terminal without a buffer that would keep a copy of the secret. Ctrl+C ends the reading, and text typed in a Windows console arrives as UTF-8.
- **Exit without a broken terminal.** Call [`restore_terminal_before_exit`](docs/API.md#before-an-exit) before `std::process::exit`. It tries to restore the previous terminal settings and leave the private screen, even if another thread was using them. Both steps share a one-second deadline. Check the result for cleanup errors.
- **Echo off for a command.** [`HiddenEcho`](docs/API.md#the-terminal-around-a-command) hides what is typed while another program runs, until that program hides it itself.
- **Colours on Windows.** [`ControlSequences`](docs/API.md#control-sequences) turns on colours and cursor moves in a Windows console and puts the console back afterwards.
- **The controlling terminal.** [`give_up_terminal`](docs/API.md#the-controlling-terminal) gives it up before the program's first question, `leads_session` tells in advance whether that can work, and `detach_from_terminal` configures a `Command` to run without it. Call `spawn` to start the program.
- **Second Ctrl+C.** `repeated_stop_signal` reports it, and [`Worker::call_cancellable_by_repeat`](docs/API.md#run-a-worker) keeps waiting after the first Ctrl+C. The second requests cancellation. A reply can arrive before the worker call observes it, and an expired deadline takes precedence. Your program decides how to ask the worker to finish after the first signal. `StopHandling::unblock_signals` makes Ctrl+C work even if the program that started yours had turned it off.
- **Ctrl+Z between hidden readings.** With `Suspend::RequestWhileHidden` a program that computes for a long time stops at once on Ctrl+Z, as other programs do. Only while a hidden reading has the echo off does Ctrl+Z wait until the program has turned it back on. [Stop signals](docs/API.md#stop-signals)
- **A command's own private screen.** `TerminalFilter::without_private_screen` leaves out a command's requests to switch the screen, for a program that shows the command's output inside a private screen of its own. Otherwise the command could close that screen and show the main one.
- **Secret text.** [`SecretText`](docs/API.md#secrettext) is a protected buffer that reads as `str` and takes `write!`.
- **Protected thread in the background.** [`spawn_on_protected_stack`](docs/API.md#protected-thread-stacks) does not wait for the work, unlike `run_on_protected_stack`. `run_on_protected_stack_with` tells the work how its stack is protected.
- **More checks.** `swap_state` tells "no swap" from "no unencrypted swap". `hibernation_possible` says whether the system may write all memory to a disk. `hardened_signature` checks the program's signature on macOS. [`path_place`](docs/API.md#where-a-path-lies-on-windows) tells whether a Windows path is on a local drive and outside the Startup folders. `Worker::channels`, and `channel` of `PrivateScreen`, `StandardInput`, `WritableFolder` and `ReservedFile`, name the handles that belong to each, so that a program can recognize them among its open ones. `OpenChannels::only_since` leaves out what was open when the program started, because Windows opens handles of its own in every program. `WritableFolder::still_new` tells whether a folder is still the empty one that was made, which isolation asks before it grants it.
- `ClosedSecret::try_with_capacity` and `try_preferring_lock` return an error when there is no memory, instead of ending the program.

### Changed

- On Linux, `restart_without_swap` no longer restarts a program whose memory is limited by its control group, because the restart would remove the limit. It returns the new `NoSwap::MemoryLimited`.
- On Windows, if all folder checks pass but the integrity level cannot be read, `FolderWrites` now reports `Unknown`. It used to report `Refused`. If the folders are otherwise valid, a drive without access lists gives `Unsupported` unless the process was refused low integrity.

### Fixed

- **Memory of other threads on Linux.** Making a secret could overwrite memory that another thread had just been given, so that the program crashed or lost data. It took more secrets than the system lets the user lock in memory (`ulimit -l`) and other threads that asked for memory at the same moment. Every version since 0.1.0 has this error.
- **A full heap.** `Secret::try_with_capacity` and the other calls that return an error when there is no memory could still end the program when the heap was full: on Linux and Android for a few bytes read from `/proc`, on macOS and iOS for a lock. They now come back.
- **Saving to a network share from a Mac.** A save could fail on SMB servers that do not support the full macOS flush. For those servers the save now falls back to `fsync` when the full flush reports an unsupported operation.
- **Saving over sshfs.** A save to a folder mounted with sshfs wrote the file and still answered that another program had replaced it. It now answers `Ok`.
- **Saving over a poor network connection.** On Linux and macOS, a save to a network folder could answer that it failed, or that the name was taken, although the file was saved: the server's answer was lost on the way. The save now looks at the name, and answers `Ok` if it finds its file there. Where it cannot tell, it still answers with an error, so look at the name before you save again.
- **Moving a folder into itself.** `rename_new` answered on Linux and macOS that the file system cannot do such a move at all (`Unsupported`). It now answers `InvalidInput`, on Windows too.
- **Names that Windows shortens.** Windows drops a dot or a space at the end of a name. `new_private_file`, `new_private_folder`, `rename_new` and `WritableFolder::create` then made `backup` when asked for `backup.` and reported success. They now answer `InvalidInput`, as saves already do. A file's path that ends in `\.` is refused too, and `rename_new` also refuses device names such as `nul` and names with a `:`. `WritableFolder::create` refused such names already, as not on a local drive (`PermissionDenied`), and now answers `InvalidInput` for them too.
- **End of input on Windows.** After Ctrl+C had ended one read of the console, a later read at the end of the input could count as interrupted too, and the program could wait forever. It now ends.
- **Too much waiting input.** On Unix, a hidden reading fails when more than 64 KiB of input wait as it begins. The error said that nothing was read, although the first 64 KiB were gone. It now says that some of the input may be gone and that no line was read.
- **Names of page files on Windows.** `unencrypted_swap` cut a page file's name that ends with a space and a number, such as `swap 2`. It now gives the whole name.
- **Clearing the stack on Android 15.** `clear_stack` and `with_cleared_stack` could crash a thread that had little stack left, because Android 15 counts the closed pages at the end of a stack as part of it. The clearing now stops above them.
- **Colours in a command's output.** `TerminalFilter` dropped some ordinary colours and text styles, such as those written with colons or with many numbers. It now lets them through.
- **Programs in the background.** On Linux and macOS, a program started with `&` or by `timeout` that asked for a hidden line could not be ended by `kill`: it stopped again each time. A signal now ends it, and it goes on once it is in the foreground. The same goes for a private screen where `stty tostop` is set.
- **Isolation asked for twice.** On Linux, a program that isolated itself, started threads and then asked for the isolation again was told that some protections were missing, although they still held. The second report now says what the first one did.
- **Ending a worker after isolation.** On Linux, a program that had limited itself to signals of its own could not end a worker that no longer answered, and the worker went on running. It now ends it, unless `Options::all_threads` isolated the library's own thread too or the system gave no handle for the worker (glibc before 2.39).
- **Shift with Home or Delete in rxvt.** If you pressed such a key in a hidden line in an rxvt terminal, the characters typed next were lost up to the first letter, so the secret read was not the one typed. Nothing is lost now.
- **Secrets in a program with a window on Linux.** After `Isolation::enter_for_window`, a secret first made once other threads ran could not use the memory that Linux hides even from its own kernel (`memfd_secret`), although the guide promised it. It now can, if the program makes this call before it starts other threads.
- **Values moved into a `SecretVec`.** `SecretVec::from_vec` left a copy of a value on the stack. The values now go straight into the protected memory.
- **Late Ctrl+Z.** On Unix, a Ctrl+Z that came just before a `HiddenInput` began to wait for a key was noticed only at the next key, and one that came together with a key only after that key was read. Both now end the wait.
- **Input after Ctrl+C.** On Unix, after a Ctrl+C handler on another thread had put the terminal back, a `HiddenInput` that was still waiting could take the first letter of the next line typed. The whole line now goes to the next reader.
- **Waiting after Ctrl+C.** On Unix, a Ctrl+C handled on another thread at the very moment a hidden reading opened, closed or took a key could leave the program waiting until Enter was pressed. The reading now ends at once.
- **Ctrl+Z around a command.** On Unix, a Ctrl+Z that the program had not answered yet was forgotten once `run_passing_stop_signals` returned, even if nothing had stopped. The program now still learns of it.
- **Echo after Ctrl+C.** On Unix, a Ctrl+C at the very moment a hidden reading switched the terminal could leave the echo off after the program had ended.
- **Arguments in the journal.** On Linux, `restart_without_swap` let systemd write the program's whole command line to the user's journal. It no longer does.
- **Folders on Windows.** `WritableFolder::create` always failed on FAT32 drives and now works there. It and saves now work on virtual disks that Windows gives no volume name. It also works when the Startup folder has been moved to a network share, and refuses a path through a link it cannot follow.
- **Registry key left open.** On Windows, `unencrypted_swap` and `WritableFolder::create` could leave a registry key open for writing, which `OpenChannels::only` then refused.
- **Results of cleared work.** `with_cleared_stack` and `with_cleared_stack_steps` left a second copy of what the work captured by value and of what it returned on the stack. Now only the caller has them in an optimized build. A debug build still leaves copies, so capture secrets by reference.
- **Private screen after an abort.** On Unix, a program that installs `StopHandling` now leaves its [private screen](docs/API.md#the-private-screen) when it aborts without a panic, for example after a failed memory allocation or, except on Android and iOS, an overflow of an ordinary thread's stack. An overflow of a [protected stack](docs/API.md#protected-thread-stacks) still leaves the screen up, so ask for enough room. Before, the screen stayed up and the secret on it stayed visible.
- **Ctrl+Z on Linux.** `suspend_now` called from a thread other than the main one sometimes did not stop the program, and asked it to stop again or, where Ctrl+Z stands for Ctrl+C, ended it. It now stops the program once each time.
- **Commands that stop themselves on macOS.** A program started without a shell could, in rare cases, wait forever for a command that had stopped itself. It now waits a moment before it lets the command go on.
- **Keeping the computer awake.** On Linux, a Ctrl+C that the program handled itself still ended the hold of `KeepAwake`. The hold now lasts until the program lets it go.
- **Pipes in Windows programs with a window.** After `Isolation::enter_for_window` a program could no longer make a pipe or read the output of a command it started. Both work again. The threads, pipes and programs that it makes later have the usual access rights. The user's other programs still cannot open the process, or the threads it has at the call, to read or change them, but as before one of them can get in through a window hook.
- **Open handles on Windows.** `open_channels` called its list incomplete while a worker ran, and listed memory that Windows shares for reading only once `StopHandling` was installed, so strict checks failed. It also could overlook files if a handle was closed while the list was read. All three are fixed.
- **Sandbox check on macOS.** `NoFileChanges` could read as confirmed because the temporary folder was not writable anyway. Only a refusal by the sandbox counts now.
- **Files on Windows.** Saves work in folders whose path is longer than 260 characters. A failed save removes its private folder even if another program, such as a virus scanner, removed a file from it first. If a save fails and its private folder cannot be removed, the error now names that folder and `remove_left` tries again.
- **Refused files on Unix.** When `new_private_file`, `new_private_folder` or a save refuses what it has just made, for example on a drive without access rights, it deletes it again. It did so even if another program had put its own file at that name meanwhile. It now checks first that the name still leads to what it made.
- **A drive pulled out during a save.** If a USB stick was taken out while a save to it ran, the error could say that nothing was left, although the unfinished copy was still on the stick. The save now answers `LeftCopy` with its path. On Windows `remove_left` removes the copy once the stick is back. On Linux and macOS remove it yourself. `remove_left` does not know what `WritableFolder::fill` or `ReservedFile::fill` wrote: remove that yourself.
- **Saves to NTFS drives on Linux.** A save to an NTFS drive mounted with ntfs-3g saved the file but left an empty private folder beside it and answered `LeftStagingLink`. It now removes the folder and answers `Ok`. The same goes for NFS folders, where a deleted file also stays while a program has it open.
- **A pipe in the place of a new folder.** On Unix, `new_private_folder` could wait forever if another program put a named pipe at the folder's name just after the folder was made. It now refuses the pipe.
- **Closed pipes after a failed restart.** On Linux, if `restart_without_swap` could not start the program again, a later write to a closed pipe ended the program. It now returns an error, as before the call.
- **Large files on 32-bit Linux.** A save failed once its file grew past 2 GiB. `open_channels` could not tell what an open file of that size was, and `close_inherited` closed it even with `Keep::ReadOnly`.
- **Ctrl+Space on Windows.** `HiddenInput::key_within` did not count Ctrl+Space as a key, although `next_char` returns it. It now does on the US keyboard layout and others that type this character with Ctrl and Shift.
- **Folder paths that end with a slash.** In a folder without write access, `publish_new_folder("name/")` reported a missing permission even if a file called `name` was already there. It now returns `Taken`, as it does for `name`.

## 0.5.0 (2026-12-22)

### Upgrading from 0.4

- **Process memory limit.** `Options::limit_memory` now takes a `u32` in MiB, so Linux and Windows apps can request 64 GiB or more. `options.limit_memory(1024)` still requests 1 GiB. If `mib` is a `u16`, use `options.limit_memory(u32::from(mib))`. On 32-bit Linux with glibc, a request for 4 GiB or more sets no limit and the report shows `Refused`. [Memory limits](docs/API.md#options)
- **Isolation reports.** `Protection::ALL` now lists 25 checks. If you hard-coded `[Protection; 21]`, let Rust infer the size with `let checks = Protection::ALL;`. Loops over `Protection::ALL` pick up the four new checks automatically.

### Swap on macOS and Windows

[`unencrypted_swap()`](docs/API.md#check-swap) used to return `SwapError::Unsupported` on both systems. It now lists where the system might write memory to disk without encryption.

- On macOS, the list contains the swap file prefix if the kernel reports unencrypted swap.
- On Windows, the list contains page files if NTFS page file encryption is off or the registry keys for that setting have changed since startup. A page file can appear even on a drive encrypted with BitLocker.

An empty list can mean that swap is encrypted or disabled. If the check cannot read the settings, it returns `SwapError::Unreadable`.

### New features

- Windows on ARM64 is now supported, including isolated workers.
- [`Isolation::enter_for_window`](docs/API.md#a-program-with-a-window) lets a desktop app keep its file dialogs, drag and drop, and clipboard. Check the returned report to see which protections the app could enable.
- [`exclude_from_capture`](docs/API.md#keep-a-window-out-of-screen-captures) asks Windows or macOS to hide a window from screen captures. On macOS 15 and later, ScreenCaptureKit can still record the window even if the call returns `CaptureExclusion::Marked`.
- [`Worker::call_cancellable`](docs/API.md#run-a-worker) lets you stop waiting for a reply by setting a flag. With `StopHandling` installed, a recorded Ctrl+C also ends the wait. If the flag is already set when the call starts, it sends nothing. After `CallEnd::Cancelled`, start a new worker if `worker.given_up()` returns `true`.
- [`equal_bytes`](docs/API.md#compare-secret-bytes) uses `subtle` to compare equal-length byte slices without stopping at the first difference. It returns immediately if the lengths differ.

### Isolation reports

The [isolation report](docs/API.md#protection-identifiers-and-report-fields) includes four new checks.

- `PrimaryLowIntegrity` checks the Windows process token and the calling thread for low integrity. Use `LowIntegrity` if you need to check every thread.
- `NoHeapInReports` tells you whether Windows Error Reporting omits the heap from crash reports. An administrator can still request a full dump.
- `NotAdministrator` checks whether the program runs without root or administrator privileges. On Windows it checks the calling thread's token. On Linux it does not check capabilities.
- [`ProtectedReturns`](docs/API.md#return-addresses-on-windows) reports hardware protection for return addresses. Windows workers request CET shadow stacks on x86-64 or pointer authentication on ARM64. CET in audit mode counts as `Refused`. On ARM64, only code that signs return addresses benefits. The crate’s Rust code does not yet sign them. On Linux and Android x86-64, the check covers the calling thread's shadow stack.

### Workers, shutdown and files

- On Windows, [`StopHandling::install`](docs/API.md#stop-signals) creates a hidden window so cleanup can run at sign-out or shutdown. Installation fails if Windows cannot create the window. Both this call and `exclude_from_capture` load `user32.dll`. Once it loads, Windows stops sending session events to console handlers.
- If a worker exits while the parent sends a request on Linux or macOS, the write now returns `BrokenPipe` without raising `SIGPIPE`.
- On Unix, `run_passing_stop_signals` closes the input pipe before waiting for a command so the command can read EOF.
- On Unix, if standard error is closed, a save moves its new file to another descriptor as soon as it opens it. Later diagnostics no longer end up in the file.
- On Windows, saving a file or folder under a name that ends with a dot or a space now returns `InvalidInput`. Earlier versions reported success, but Windows drops the dot or space from ordinary paths, so the result could not be found under that name.
- On macOS, `read_secret_line` now accepts a socket or `/dev/null` as standard input. Earlier versions returned an error.
- On Linux and Android, private folders and saves now work in directories with the setgid bit set.
- On Linux, `restart_without_swap` preserves dollar signs in the executable path and arguments. Before restarting, it checks that the path still points to the running executable.

### Memory and isolation fixes

- `unlocked_counts()` skips empty writes and end of input. It counts an unlocked buffer if a read fails or panics because the reader may already have written part of a secret.
- `MemoryLimited` accepts an existing limit tighter than the one requested.
- On Linux and Android, `unencrypted_swap()` now lists swap on a dm-integrity or dm-verity device with no encryption below it. It used to count as encrypted.
- On Linux, `available_memory()` treats a cgroup with a known limit but unreadable usage as having no room left.
- On Windows, `open_channels` lists each standard stream even when several share a handle. It also flags more handles as writable, including those that can delete directory entries or change permissions.
- On macOS, `NoNewPrograms` can now confirm that the sandbox blocks both starting a program and forking.
- On Windows, `Isolation::enter_with_folders` can now confirm `LowIntegrity` and `FolderWrites` after the process switches to low integrity.
- On Linux, a thread name with invalid UTF-8 no longer prevents checks for a debugger, the thread count or a shadow stack.

### Terminal fixes

- On Windows, the console code wipes temporary copies of input records and text sent to a private screen or hidden input. `HiddenInput::key_within` now finds a queued key even after more than 64 other events, and a character typed with Alt and the numeric keypad.
- On Unix, signal mode sets Ctrl+C as the interrupt key and restores the previous key afterward. `TerminalFilter` recognizes a UTF-8 string terminator split across writes.

### Tests and packaging

- CI now runs tests on Windows ARM64, an iOS simulator and an Android emulator. A new test checks that the API guide names public items. New fuzz targets cover user ID mappings, Windows page file lists and Linux memory mappings.
- The Cargo package omits the [audit reports and test harnesses](https://github.com/hobby-eng/secret-protection-core/tree/main/docs/audits). They remain in the repository.

## 0.4.1 (2026-12-07)

Version 0.4.1 fixes worker starts on Windows when several workers of one program start at the same time. Nothing changes for code built for 0.4.0.

- On Windows, workers of one program that start at the same time in one Windows session no longer fail with "The system cannot find the file specified". Windows's AppContainer profile calls for one name, made together, undid each other: one start deleted the profile another was using. Now the starts of a program in a session take turns, through a mutex of that session named after the AppContainer: one at a time makes or finds the profile and creates the worker's process. A start that cannot take the mutex within 10 seconds, or cannot open it, goes on without it and may fail as before. Starts in different sessions of the same user do not take turns. A profile that Windows refuses for any reason other than an existing one now stops the start, naming Windows's answer.
- A Windows worker start that fails at the AppContainer profile and the calls that make it, the pipe, the process creation with its attributes and access lists, or the readying of the suspended worker now names that step, and a failed process creation says whether the start made the profile. Finding the program's own path and cloning the connected pipe still give the system's error alone. A worker that sends no startup report is named as such on every system.
- On Windows, `remove_left` keeps the record of a private folder that it could not read after removing what was staged, so that a later call tries again. The reading's error was taken for something else in the folder, and the record was dropped.
- `TerminalFilter::filter` says that one of the pieces it hands on may end inside a character or a sequence. Joined, the pieces of a call are whole characters and sequences; a sink that reads each piece as text on its own, as `str::from_utf8` does, must join them first.

## 0.4.0 (2026-12-06)

Version 0.4.0 adds private file publication, strict work and stop-signal handling. **Rust 1.100 or newer is required.**

### Changes in behavior

- Stack clearing now leaves a minimum margin of 16 KiB, up from 12 KiB. The short forms stop 20 KiB above the end. `clear_stack_bytes` rounds the requested depth up to a whole step.
- `displayable` escapes more characters and writes escaped characters as code points, such as `\u{202e}`, in place of U+FFFD. Update code that compares the displayed text.
- `read_hidden_line` returns `InvalidData` on Enter when the line contains an unsupported control key. To discard those keys as before, pass `Reading::new().control_keys(ControlKeys::Drop)` to `read_hidden_line_with`. Use `ControlKeys::Keep` if the caller handles them.
- On Windows, `run_on_protected_stack`, `open_channels` and `close_inherited` now work. Review callers that fell back on `Unsupported`. Call `close_inherited` before wrapping inherited nonstandard handles in owned values. [Closing inherited descriptors](docs/API.md#close-inherited-descriptors)

### Stack clearing

- `clear_stack_steps` and `with_cleared_stack_steps` let callers choose the depth, step and margin. `with_cleared_stack_steps` also takes a cushion. [Stack-clearing API](docs/API.md#clearing-the-calling-threads-stack)
- Clearing now wipes caller-saved registers on x86, x86-64 and AArch64, including vector and predicate registers where supported. It also reaches shallow work at the deepest point of the main stack on Linux and Android. On WebAssembly, the clearing code wipes the stack words it used itself. [Stack-clearing details](docs/TECHNICAL.md#clearing-the-stack)
- The Windows implementation of `run_on_protected_stack` checks the requested stack protections before running the closure and clears the stack after it. [Protected stacks](docs/API.md#protected-thread-stacks)

### Stop signals and commands

- `StopHandling` records stop signals, restores terminal settings and can run cleanup registered through `on_stop_signal`. Unix programs can handle Ctrl+Z as a suspend request or as an interrupt. After `fork`, the child records its own signals. Notification and forwarding stay with the process that registered them. Windows console events depend on the process and console settings. [Stop signals](docs/API.md#stop-signals)
- `run_passing_stop_signals` waits for a command and forwards stop signals on Unix. Linux and Android use a pidfd when available. On Windows, eligible commands receive events from the shared console. `CommandEnd::signal_refused()` reports a refused Unix send. [Command behavior and limits](docs/API.md#a-command-in-a-fresh-process)
- `TerminalState` saves terminal settings around a command and restores them without waiting for output to drain. The restore can be refused while a hidden read holds the terminal. [Terminal state](docs/API.md#the-terminal-around-a-command)

### Reading and showing secrets

- `Reading` configures stack clearing and how much excess input to discard. Pass it to `read_hidden_line_with`, `read_secret_line_with` or `HiddenInput::open_with`. Ctrl+C at the start of a hidden read now cancels `read_hidden_line` or arrives as U+0003 through `HiddenInput` in key mode. [Hidden terminal input](docs/API.md#hidden-terminal-input)
- `PrivateScreen` and `Worker::start_on_terminal` can use `/dev/tty` when the terminal's own path is inaccessible, as after `su`, if it is the controlling terminal. On Linux, a private screen's thread can give way while its owner enters isolation. [Private screen](docs/API.md#the-private-screen)
- `TerminalFilter` lets worker text and drawing sequences through while dropping controls such as clipboard operations and terminal queries. `TerminalFilter::one_screen` tracks both output streams when they share a screen. [Worker terminal output](docs/API.md#a-workers-writes-to-the-terminal)
- `terminal_size()` reports terminal dimensions. `terminal_acts_on_sequences()` checks whether standard error's terminal can use control sequences. `write_secret_to_stderr()` writes through the same direct output path as `write_secret()`. [Terminal and output APIs](docs/API.md#handle-input-and-output)
- `displayable_os` escapes non-UTF-8 bytes in system names. `undisplayable` tells whether a character needs escaping. [Display and error formatting](docs/API.md#error-handling-and-formatting)

### Saving files

- `publish_new_file` and `publish_new_folder` stage private content and refuse to replace an existing destination. `publish_new_file` flushes its data before publication. A folder writer creates entries through `StagedFolder` and flushes its own files. Use `remove_left` to retry staging cleanup. [Save APIs and error handling](docs/API.md#save-files)
- A failed final name check can return `Replaced` after publication on Unix. Cleanup can fail after an object has been published. `new_private_file`, `new_private_folder` and `rename_new` support callers that need individual steps. [Publication and cleanup details](docs/TECHNICAL.md#saving-files)

### Secrets and memory

- `strict` runs work on a protected stack and refuses buffers that lack the requested guarantees. `strict_required()` returns the requirements to pass to `strict` on another thread. `strict_refused()` reports a refusal during strict work. [Strict work](docs/API.md#strict-work)
- `Secret::read_from` reads into secret storage, rejects input beyond the caller's limit and checks the required guarantees before using each buffer. The optional `nfkd` feature adds `Nfkd` to normalize passwords or passphrases into a `Secret`. [Secret buffers](docs/API.md#secret) and [password normalization](docs/API.md#normalize-a-password)
- Small `Secret` and `SecretVec` allocations on Unix and Windows can reuse wiped, locked pages. `ClosedSecret::preferring_lock` prefers a lock on Windows when it cannot keep the pages both locked and closed. `WorkArea` now has 4 KiB alignment on WebAssembly too. [Memory allocation and reuse](docs/TECHNICAL.md#a-secrets-pages)
- `available_memory()` estimates how much memory is available under the current system and process limits. `lockable_bytes()` estimates the remaining lock budget, and `unlocked_counts()` counts secret storage used without a lock. The crate now raises the soft lock limit to the hard limit where allowed, and large Linux and Android work areas ask for locks too. [Memory queries](docs/API.md#check-free-memory)
- `restart_without_swap()` can restart a Linux program in a scope that forbids swap. `swap_forbidden()` now recognizes cgroup limits when namespace mounts are present, as on some systems running snapd. `core_dumps_off()` checks whether core dumps are disabled. [Swap](docs/API.md#check-swap) and [core dumps](docs/API.md#check-core-dumps)
- `KeepAwake` asks the OS to prevent idle sleep while the value is held. User actions and some power conditions can still put the machine to sleep. [Sleep behavior by platform](docs/API.md#keep-the-system-awake)
- `raise_fork_patience` can increase how long Linux waits for the secret-memory fork gate. The `fault-injection` feature lets tests simulate a refused change in buffer access. [Fork and secret memory](docs/TECHNICAL.md#using-buffers-after-fork) and [fault injection](docs/API.md#faults-for-a-programs-tests)

### Workers and Windows isolation

- `Worker::set_end_grace` sets the grace period for worker shutdown, including shutdown after an exchange error. Windows workers can now complete isolation when a new thread appears during its checks. [Worker shutdown and isolation](docs/TECHNICAL.md#the-worker-process)
- `WritableFolder` and `Isolation::enter_with_folders` can grant a Windows process access to a private writable folder. Other low-integrity locations can remain writable. [Folder grants](docs/API.md#grant-folders-for-writing)
- Windows `open_channels` reports handles and writable shared mappings. It marks the inventory incomplete when a handle's type cannot be determined. `close_inherited` keeps the standard handles and can keep eligible read-only files and pipes with `Keep::ReadOnly`. [Channel inspection](docs/API.md#inspect-open-channels)
- The worker loads its AppContainer APIs from System32 and uses `ProcessPrng` for startup randomness. For Windows GNU builds, `lto = true` removes the standard library's unused `userenv.dll` import. On MSVC, `-C target-feature=+crt-static` links the C runtime statically. Review imports added by the application too. [Windows isolation and DLL loading](docs/TECHNICAL.md#windows)
- The crate uses `windows-sys` 0.101 and builds with Rust 1.100.1.

## 0.3.1 (2026-11-30)

Buffers of any size, as a program that keeps large data in `Secret` has them. Nothing changes for code built for 0.3.0.

- A `Secret` or a `ClosedSecret` never written to nor lent for writing, and on Unix and Windows a `SecretVec` that never held a value, are given back untouched on drop, as a `WorkArea` never borrowed for writing is: their pages are still the zeros the system made. A large buffer let go on a failure, a refusal for want of a lock included, no longer makes all its pages resident to wipe them. One written to is wiped whole, as before.
- On Windows every `Secret`, `ClosedSecret` and `SecretVec` grows the working set by its own whole pages and gives them back on drop, as a `WorkArea` does, so that buffers beyond a mebibyte in all are locked too. They shared one raise of a mebibyte before.
- On Linux the crate keeps track of 4,096 of its own mappings of secret memory, where it kept 256, and a secret that finds no room in that list takes ordinary pages: more secrets than the list held were named shared mappings, which made `OpenChannels::only` refuse.

## 0.3.0 (2026-11-30)

Three changes break code built for 0.2.0: `Protection::ALL` is two entries longer, so code that names its type, `[Protection; 19]`, no longer compiles; `SecretError` has a new variant, `NotGuaranteed`, and is `#[non_exhaustive]` from now on, so a `match` on it needs a wildcard arm; and `Worker` is neither `Send` nor `Sync` any more, so code that moves a worker to another thread or shares it no longer compiles: the thread that started it calls, ends and drops it, as on Linux and Android another thread may have a descriptor table of its own, where the worker's numbers name other files. Everything else adds to 0.2.0.

### New features

- `SecretVec<T>` keeps values of a type, such as dates or the numbers of words, in pages of their own, as a `Secret` keeps bytes: locked, out of core dumps and child processes where the system allows, never grown. Each value is wiped and dropped in place, then the pages are wiped whole, padding included.
- `ZeroingAllocator` is the system's allocator, wiping every block before it frees it; a program registers it with `#[global_allocator]` so that the copies its dependencies make in ordinary memory are wiped too.
- `Secret::try_zeroed` and `Secret::try_with_capacity` return `NoMemory` where the system gives no pages, rather than ending the process, and `WorkArea::wipe` clears an area in place between the rounds of a computation that keeps it.
- `clear_stack_bytes` clears a depth of the stack the program gives, and every clearing now stops 16 KiB above the stack's end where the system names it (Linux, Android, Apple's systems, Windows, WebAssembly), so a depth past what the thread has is cut short instead of hitting its guard page.
- `Options::limit_memory` caps the memory the process may use for its data (`RLIMIT_DATA` on Linux, a job's limit on Windows), so a runaway allocation ends the program rather than pushing secrets out to swap (`Protection::MemoryLimited`). A stricter limit the process has stays; on Windows the limit shares one job with the desktop limits, nested in the job the process is in, if any. `Options::leave_terminal` gives up the controlling terminal on Linux and macOS, so code in the process cannot type into it, which macOS's sandbox does not refuse (`Protection::NoControllingTerminal`).
- `close_inherited` closes the descriptors a program was started with, keeping on request those open only for reading, as an AppImage's runtime hands over, and reads the table back from the system's listing; without one it answers `NoTable`, and a descriptor whose state cannot be read is `Unreadable`. It is `unsafe`: it must run first in `main`, while nothing owns a descriptor.
- `unencrypted_swap` names the swap areas that may write memory to a disk unencrypted, on Linux and Android, telling a partition by its device number, and `swap_forbidden` tells whether the process's control group lets it use no swap now (cgroup v2's `memory.swap.max` at 0), a snapshot of the policy that says nothing of hibernation or of memory charged before a move; it reads the /proc files byte for byte and the limits through the group's own folder, which must lie on the cgroup2 mount found and list the process.
- `require` on `Secret`, `SecretVec`, `WorkArea` and `ClosedSecret` checks in one call that a new buffer's pages have every `Guarantee` asked for, locked, out of dumps or out of children, before any secret goes in.
- `displayable` shows as U+FFFD, in a line of outside text such as a file's name, each character a terminal would act on rather than show: every control character, line breaks and tabs included, the line and paragraph separators and the marks that turn text right to left.
- `HiddenInput` switches the terminal as `read_hidden_line` does, for a program that edits its line itself, with Ctrl+C as a key or left a signal (`CtrlC`). `read_secret_line` reads a line of a script's standard input a byte at a time into a `Secret`. `PrivateScreen` asks the terminal for its alternate screen to show secrets, through `PrivateScreen::write` on a handle of its own taken and checked when it is entered, and clears it when it is left; `PrivateScreen::prepare` opens the terminal before isolation for the screens entered after it. `restore_terminal_on_signal` puts the terminal back and stops the screen's writes, on Unix from a signal handler with no lock and no wait, on Windows from a console control handler that waits up to 50 ms for the console's turn, and leaves the clearing to the program's ordinary code. A terminal without an alternate screen keeps what was shown in its scrollback. A reading waits for a key with every signal blocked but during the wait, so that a handler of its thread ends it at once.

### Changes

- On WebAssembly `with_cleared_stack` and `clear_stack` now overwrite the stack, down to 16 KiB above the lowest address the linker gives it. They overwrote nothing before.
- `Protection::ALL` holds the two new protections, so its array is two longer, a change that breaks code naming its type, and `Isolation` has two new fields, `memory_limited` and `no_controlling_terminal`.
- In a build that aborts on a panic, the first `PrivateScreen`, `HiddenInput` or `read_hidden_line` puts a panic hook ahead of the program's own, which leaves the private screen and puts the terminal back before the program ends.
- `HiddenInput` belongs to the thread that opened it and, like `Worker`, is neither `Send` nor `Sync`. On Unix each private screen's session has a thread of its own, started by `enter` and ended by its leave, which makes every write through the session's own descriptor; `write` lends it the caller's text, written with no copy. While a screen is up the process has that thread, so a program that isolates itself then finds two threads: leave the screen before isolation, or check `whole_process` and each measure's `reach` after `Options::all_threads`.
- One hidden reading at a time in a process: while a `HiddenInput` is open, another `HiddenInput` or a `read_hidden_line` is refused with `ResourceBusy`, and so is a `HiddenInput` while a `read_hidden_line` reads, rather than take its hidden settings for the ones to restore. A reading works on copies of the standard streams, taken first and checked; on Unix a copy beyond `pselect`'s reach refuses the reading rather than use the stream itself, and a pseudo-terminal's controller is no terminal.
- On Linux and Android the main thread's stack end follows the kernel's own rule, read from `/proc/self/maps`: the stack's top less its limit, and no closer than 256 pages to the mapping below. A clearing there stops a page below the lowest page the stack has reached, so that it makes the stack grow by that page and the frame that stops below it at most. Entering isolation on the main thread reads that stack first, so that a clearing after isolation opens nothing. A caller on a stack the system does not name for its thread, as a coroutine's, gets nothing cleared, and so does a thread on WebAssembly whose stack lies in the heap.
- Two new fuzz targets: `lines` runs the reader of `read_secret_line`, and `cgroup` the reading of /proc/self/cgroup and /proc/self/mountinfo that `swap_forbidden` does.
- On Windows a worker start with a deadline reads it again just before the worker's process is created and before it runs, and ends a worker past it, or one whose handle could not be limited, before it ran, waiting up to 2 seconds to confirm it.
- A clearing of the stack whose end the system does not give clears nothing, where it cleared 128 KiB before.
- `with_cleared_stack`, `clear_stack` and `clear_stack_bytes` write their frames of 4 KiB twice, the second time half a step lower: one pass left a few bytes of each frame unwritten on 32-bit x86, Apple's AArch64 and Windows, where a work's bytes stayed. `clear_stack_bytes` returns the depth its zeros' arrays covered; the stack the clearing takes runs past it by the half step and each frame's own bytes. On Apple's systems a clearing stops a page higher, above the guard page of the main thread of macOS on Apple silicon.
- On Windows `write_secret` writes redirected output, and `read_secret_line` reads standard input, through std's file I/O on a copy of the handle, which waits for an operation on an asynchronous handle, or ends the process where it cannot tell that the operation ended, rather than through `WriteFile` or `ReadFile` on the handle as given.

## 0.2.0 (2026-11-26)

### New features

- `Worker::start_within` and `Worker::call_within` take a deadline. When it passes, the start or call fails with `TimedOut` and the worker is given up, terminated where a stable handle exists (Windows, Linux with a pidfd), so a worker that stops answering no longer blocks its parent for longer than the deadline and the shutdown wait. `start` and `call` keep waiting without a deadline.
- `Isolation::enter_requiring_process_wide` and `Isolation::require_process_wide` require each listed protection, and `WholeProcess`, to cover every thread, the rule a worker is admitted by. `Missing` from them lists every unmet protection.
- `with_cleared_stack` and `clear_stack` overwrite 128 KiB of the calling thread's stack below the caller's frame after secret work, for computations whose dependencies leave their state on the stack, such as the lanes of a password hash.
- `read_hidden_line` reads a line typed on a terminal (Unix) or console (Windows) into a `SecretLine`, shows none of it and says how the line ended (`LineEnd`). Echo, the terminal's own line editing and its signal keys are off while it reads, as the terminal reports back, and restored after, a failed restore being an error. Input waiting when the reading starts or left when it ends, up to 64 KiB, is dropped, and the 16 KiB of stack below it are wiped. It uses only the standard streams the process holds, so an isolated worker on the terminal reads the line itself.
- `WritableFolder::create` makes a new private folder before isolation, and `Isolation::enter_with_folders` lets the program write beneath it and nowhere else (`Protection::FolderWrites`): on Linux a Landlock rule beneath each folder, and a filter that then lets new files of mode 0600, folders of mode 0700, links, renames and removals through and still refuses every other change; on macOS a sandbox rule beneath the folder. A folder is granted only while it is still the one made and empty, and only by the first isolation.
- `OpenChannels` lists the shared memory the process can write (`shared_mappings`), a way out with no descriptor, and `OpenChannels::only` refuses unless the inventory is complete and holds only the named descriptors and no such memory. `OpenChannels` has a new public field.
- `Options::all_threads` puts the Landlock layer from Linux 7.0, and with it the seccomp filter, on every thread of a process that already has other threads when it isolates itself (TSYNC), so that each protection they enforce reaches the whole process; each measure's reach and `whole_process` say how far they went. Below Landlock ABI 8 both stay on the calling thread, as the filter's rules count on the layer; a kernel without Landlock puts the filter alone on every thread. The layer's TSYNC is tried once per process, after a filter allowing everything, put onto every thread first, showed that no thread holds a seccomp filter of its own; otherwise the whole call stays on the calling thread, while a later call may still put the filter alone onto every thread. Linux isolation calls run one at a time.
- Intel macOS (`x86_64-apple-darwin`) is a supported target, and CI runs the tests there, as it now does on Windows with the GNU toolchain and for WebAssembly in Node. 32-bit Linux stays a test, not a supported platform; Android and iOS are built and linted, with no runner testing them yet.

### Breaking changes

- On Linux no worker starts unless Yama's `kernel.yama.ptrace_scope` is 1 or more and the program runs in the first user namespace: from `exec` until its isolation the worker is dumpable, and in a user namespace its user owns it stays open to the user's processes after it too, so its report would prove nothing. Every start fails first with `WorkerError::Start` of kind `PermissionDenied`. `NoMemoryReading` of a program started in a user namespace reads `Unknown`.
- The Linux filter also refuses `prctl(PR_SCHED_CORE)`, whose cookie can be shared to and from other processes.
- On macOS `NoMemoryReading` is confirmed only when the program's code signature has the hardened runtime and not `get-task-allow`, which also keeps `task_for_pid` out; `PT_DENY_ATTACH` alone stops only `ptrace`, so without that signature it reads `Unknown`.
- On Windows a process's access list no longer grants its user `PROCESS_QUERY_LIMITED_INFORMATION`, with which another process of the user opened its token and changed the default list of the threads it starts later.
- A Windows worker runs in a less privileged AppContainer, without ALL APPLICATION PACKAGES (`S-1-15-2-1`): its program file and the libraries it loads must let ALL RESTRICTED APPLICATION PACKAGES (`S-1-15-2-2`) read and run them, as Program Files and System32 do, and files, registry keys and services open only to ALL APPLICATION PACKAGES are closed to it.
- `OpenChannels` has a new public field, `shared_mappings`, and is `#[non_exhaustive]`: code that builds it with a struct literal or matches it without `..` no longer compiles. Read its fields, or call `OpenChannels::only`.
- On Linux a worker with another thread at its start is refused as unclean (`WorkerError::Unclean`), as that thread may hold a descriptor table of its own; before, it was refused for `WholeProcess`, or admitted after an earlier call had put the filter on every thread.
- On Windows `ClosedSecret::locked` keeps its pages locked and open, and `is_closed()` is false: Windows unlocks a page it makes inaccessible, and the page file can then take it. `ClosedSecret::with_capacity` still closes its pages, and `is_locked()` is false from the first closing. Before, a closed secret reported a lock it no longer held.

### Changes

- On Windows the worker process and its first thread are created with their restricted access lists. Before, they had the default lists until the worker isolated itself, and another process of the same user could open the worker in that interval. A worker also starts suspended, and runs only once its token's default list keeps the threads Windows starts in it before its census, such as the loader's, as closed. It has no console any more, and its child-process, extension-point and image-load policies are set when it is created, not by the worker after its start-up code.
- Every Unix worker leaves its parent's session, the one on the terminal too, so no worker can type into the shell through a controlling terminal (`TIOCSTI`). `start_on_terminal` now gives the worker this program's terminal, opened anew for reading and writing, as its standard error, or `/dev/null` without one, never a socket or file the parent's standard error points to; `/dev/tty` no longer opens in it. A worker that cannot leave the session is not clean.
- The macOS sandbox writes data only to `/dev/null` and the process's own terminal, without mode or owner changes, allows ioctls only on that terminal and refuses reading the user's other terminals. It used to allow every write and ioctl on every terminal.
- Linux clears the dumpable flag and the core limit before entering the user namespace. Before, another process of the user could open the process's memory in between.
- The Linux filter limits resource limits, scheduling, page placement and robust-list reads to the process itself and refuses `kcmp`, `process_madvise` and `ioprio_set`. `signals_to_self_only` also refuses the `fcntl` owner commands, and `refuse_file_locks` refuses leases.
- Protected stacks on Linux ask for small pages, as secrets do. Linux starts a worker from `/proc/self/exe`.
- A Unix start with a deadline also bounds the wait for the launch. A deadline too far ahead for the clock to hold waits without one, as the documentation now says.
- On macOS a process whose standard streams are not terminals gets no terminal rule at all, `/dev/tty` included, so it cannot type into a controlling terminal.
- A worker reuses one request buffer, wiped after each request, instead of making a new secret for every frame; on Windows a call with a deadline starts one watchdog thread instead of four.
- Linux enters its user namespace only when the cleared dumpable flag reads back. `signals_to_self_only` also refuses `F_SETSIG` and setting `O_ASYNC`, after which a terminal would name its foreground group as the owner by itself; `refuse_file_locks` also refuses delegations (`F_SETDELEG`). Calls on a process accept only 0, the caller, so that a child of `fork` cannot name its parent.
- On Windows a start or call with a deadline goes by the clock: work that ends past the deadline fails, and the launch checks the deadline before and after the calls that cannot be cut short. A Unix launch that finishes after its start gave up is ended through its stable handle.
- The macOS sandbox keeps reads off every terminal device but the process's own.
- Linux counts a process's threads by the kernel's own count in `/proc/self/status`, and a tracer check that listed fewer threads than that is unknown. The filter's private marks belong to the 0.2 line, so a filter of 0.1 that another dependency of the same program put in never counts as this version's.
- `with_cleared_stack` also clears the stack when the work panics and unwinds, writes the zeros once, and keeps the work below a cushion of unwritten stack, so that the clearing reaches the top of its frames. WebAssembly clears nothing, as the crate cannot tell how much of its stack is left below the work.
- `read_hidden_line` reads the terminal's settings back after restoring them and fails when they differ, or when the input waiting before or after the reading could not be dropped; the restore comes before the closing line break, and its error wins over the reading's. It never sets the two bits the terminal changes by itself, `PENDIN` and `FLUSHO`: output a Ctrl+O was dropping shows again, and the read-back passes over both, as macOS sets `PENDIN` itself when line editing comes back on. On Windows a console that cannot drop its waiting input is refused, and the mode is read back after the restore. A mouse report at column or row 95 no longer counts as Backspace.
- `WritableFolder::create` checks the folder made before it changes its mode, and on a failure removes it only while it is still that folder. On macOS `is_private` is false when an access list on the folder or above it allows anything to anyone, when a volume is mounted to ignore owners, or when someone else could move the folder or a folder above it, as the sandbox grants a folder by its path.
- The macOS channel check counts writable memory whose writes reach a file or another holder, and memory a child of fork would share. The program's own data segments and an allocator's guard pages no longer count, and the `os_log` buffer that isolation brings in is left out when one region alone looks like it. An error of the region walk other than its end leaves the inventory incomplete. The macOS file probe runs outside the granted folders, under a name no other user can guess, and the process's own terminal may have dots, dashes and underscores in its name.
- A Unix worker start checks its deadline again just before each launch attempt, after the lookup of `pidfd_spawn` too. On Windows the wait for the worker's pipe checks the deadline and the worker on every turn, also after another process was put off.
- With file changes refused, the Linux filter also refuses `F_SET_RW_HINT` and `F_SET_FILE_RW_HINT`. A child of `fork` no longer leaves out of the channel check memory its parent recorded as its own secret memory.
- A work area never lent for writing is given back untouched instead of wiped: it still holds the zeros the system made, and filling in its pages brought a large unused reservation, such as one whose computation never started, into memory.
- On 32-bit Linux the check that `sendmsg` is refused passes its arguments as machine words; it passed 64-bit values, which that system reads as other arguments.
- On Windows `enter` sets and reads the access list of the calling thread through its pseudo handle. A worker in its AppContainer could not open its own first thread, which starts with the restricted list, so its memory would have read as open to others and the worker would have been refused. `write_secret` takes a character device that refuses `GetConsoleMode` for want of the read right for a console too, so a console open only for writing gets UTF-16.
- On macOS `WritableFolder::is_private` is also false when a symbolic link on the folder's path belongs to someone else or lies in a folder someone else may change, and an access-list entry of any kind but deny counts as allowing. The file-write probe passes over a temporary folder that does not exist instead of reporting file changes as allowed. `WritableFolder::create` drops a final `/` or `/.` from its path, after which the check of the path would follow a link.
- `read_hidden_line` also turns off flow control (`IXON`) and the input changes that drop Enter (`IGNCR`) or the eighth bit (`ISTRIP`), refuses an input set not to wait (`O_NONBLOCK`), takes no descriptor open only for `ioctl`s, and does not drop input a second time after a failed first drain.
- With `Options::all_threads` a fork on another thread waits until the Landlock layer is on every thread and recorded, where an earlier call put the gate of secret memory in place and it is free within 100 ms. On Linux with a pidfd a worker that ends by itself just as its shutdown wait runs out counts as ended. `run_on_protected_stack` rounds the system's least stack size up to whole pages, the `Debug` text of a `WorkArea` no longer reaches its pages, which ended a child of `fork`, and a worker gives back its request buffer before it takes a larger one.
- On Linux a worker's standard input and output are two pairs of connected sockets instead of pipes: another process of the same user could open the parent's pipes again through `/proc/PID/fd`, and read or change requests, answers and the startup report; it cannot open a socket so. The channel stays as private as the parent, which a process allowed to attach to it can still read.
- A size whose pages would span more than `isize::MAX` bytes, the most a Rust slice may, is no longer mapped, though a 32-bit system could map it: work areas and protected stacks refuse it, and a secret of that size ends the program, as a size the system cannot map does.
- On Unix an exchange with a worker that ends past its deadline fails with `TimedOut` when it failed for another reason too, as on Windows. `Worker::start_within` answers `Unsupported` on WebAssembly instead of reading a clock that is not there.
- After a reading that ended as it should, `read_hidden_line` drops the input that arrived after its last drain with `tcflush` just before it puts the terminal's settings back, never with `TCSAFLUSH`, which first waits until all output is sent. A key typed between the two calls goes to the next reader, as documented. The Linux filter lets that flush through, `TCFLSH` with `TCIFLUSH` alone.
- A line typed on past its capacity counts the extra keys with a checked addition: a count that would leave the range of `usize` refuses the line with `InvalidInput`, where it could overflow on a 32-bit system.
- On Linux, when the launcher needs a descriptor table of its own and starts a thread for it, `Worker::start_within` checks its deadline there too, just before the launch, and again before it falls back from `pidfd_spawn` to `posix_spawn`.
- A request or an answer longer than a `Secret` can hold on the system is refused before anything is allocated, whatever the caller's limit: on a 32-bit system such a frame used to end the program.

### Build and verification

- A release is built only after the tests on every platform, the dependency audit and a short fuzzing run pass for the tagged commit.
- `THIRD_PARTY_NOTICES.md` names the versions in `Cargo.lock`, which CI now checks. In 0.1.1 it still named zeroize 1.9.1 and landlock 0.4.7.
- CI checks that `THIRD_PARTY_NOTICES.md` names exactly the packages of the library's dependency tree with their complete versions; the fuzz workspace pins `libfuzzer-sys` exactly, and a release fuzzes only with the checked-in fuzz lockfile, before and after.
- CI runs the stack-clearing tests in the release profile on Linux x86-64 and ARM64, macOS and Windows; the tests read the stack through the system on each.
- CI runs the terminal tests under `strace` on Linux and fails on any terminal change that waits for output (`TCSADRAIN`, `TCSAFLUSH`, `tcdrain`), which a test terminal, holding no output, cannot show by itself; for macOS, which has no `strace`, it reads the source for such calls.
- CI checks the formatting of the Markdown, JSON, TOML and YAML, and lints a 32-bit Linux without this crate's filter.
- CI runs the tests on Intel macOS, on Windows with the GNU toolchain as well as MSVC, and on 32-bit x86 Linux (`i686`) for the 32-bit sizes, and runs the WebAssembly checks of `wasm/` in Node. 32-bit Linux, like the 32-bit ARM target CI lints, is a test, not a supported platform. Android and iOS, the simulator on Apple silicon included, are compiled and linted, and the README says that no runner tests them yet.
- A release runs every fuzz target for 90 seconds before it packages; the tag also starts a 30-minute campaign of each target on GitHub (`fuzz.yml`), which the release does not wait for.
- Three more fuzz targets reach what crosses into the process: `frames` (the worker's requests and the parent's answers), `roster` (the thread list of a Windows worker's census) and `editor` (UTF-8 and UTF-16 input through the line editor); `report` reads the clean-start flag too, and `setting` the Windows channel. The readers they reach are the ones the program runs, moved into functions of their own.

## 0.1.1 (2026-11-24)

- Dependencies take compatible version ranges instead of exact versions, so a program that also needs a newer libc, zeroize, landlock or windows-sys builds with this crate. `Cargo.lock` keeps the versions the crate is tested with: zeroize 1.9.2 and landlock 0.4.8, the rest unchanged. The public interface is the same as in 0.1.0.
- The package on crates.io is the file the signed GitHub release attests.

## 0.1.0 (2026-11-15)

### Memory and input

- `Secret` holds bytes at a fixed capacity. `Secret::zeroed` and `as_mut_bytes` let an application fill the buffer directly. `WorkArea` provides zero-initialized scratch space for computations such as Argon2id. Both types wipe their storage on normal drop in the owning process.
- `Secret::locked` and `WorkArea::locked` return an error if the allocation cannot be locked. Native buffers have guard pages. On Linux the library requests small, unmergeable anonymous pages for secrets and leaves the work area's page size to the kernel. WebAssembly can return `None` for an allocation that `WorkArea::new` cannot satisfy.
- `ClosedSecret` restricts page access between callbacks. `is_closed()` reports whether closing succeeded. `run_on_protected_stack` checks the requested stack properties before starting the thread and wipes the stack after it exits.
- `SecretLine` collects typed characters in a fixed-capacity buffer. `Keystroke::to_bytes` produces a frame that wipes its bytes on drop. `write_secret` writes directly to standard output after flushing buffered output.

### Forks and process isolation

- Unix allocations remember which process owns them. An inherited owner reports its protection flags as false, skips the parent's mapping on drop and aborts on fresh byte access. `is_out_of_children()` reports whether the OS excluded the contents from a fork. Borrowed slices and active protected stacks have separate [fork requirements](SECURITY.md#memory-and-copies).
- On Linux, kernel secret memory uses a close-on-exec descriptor and coordinates with `fork` while that descriptor is open. If setup happened too late in a multithreaded process, signals cannot be blocked, or the fork gate stays busy for 100 ms, the allocator falls back to anonymous pages.
- Each isolation measure reports its outcome, scope and evidence. `Isolation::enter_requiring` lets an application stop before reading input when a required measure is unconfirmed. `open_channels` lists the open descriptors it could inspect on Unix and indicates whether the list is complete. Windows and WebAssembly return an unsupported error.
- On supported Linux architectures and on supported Android native threads, the syscall filter restricts new sockets, program execution and operations through existing descriptors. Optional rules restrict file locks, `sendmsg` and signals. Linux can also lock process memory, apply Landlock rights through ABI 9, and request user, network and IPC namespaces together. A connected socket may remain usable. Failed filter or Landlock setup can be retried.
- Linux and Android check both supported kinds of speculation. A CPU that needs no mitigation can confirm the measure. When the kernel exposes too little information, the result can be unknown. On Linux, a tracer outside a PID namespace can be invisible. A denied probe alone cannot confirm that the crate installed its own filter.
- On macOS, the library requests debugger protection before entering the sandbox. File and socket probes count as confirmation only with the crate's profile in place. The file probe uses exclusive creation, then tries to unlink the probe path if creation succeeded.
- On Windows, the library reads back the process and thread access controls, token integrity, job limits and supported mitigation policies. Options can restrict dynamic code and require Microsoft-signed images. The default DLL search uses the application directory and System32. Working-set updates are serialized, and a work area reports a successful lock even when its working set did not grow.

### Workers and verification

- `Worker::start` and `serve` run secret operations in a separate process. Unix workers close inherited nonstandard descriptors before the executable starts. Windows workers start in an AppContainer without inheriting handles. The parent and worker authenticate the local pipe connection before exchanging thread lists and the startup report.
- On Windows, a standalone check reports `Unknown` when it needs a thread list the OS withholds. During worker startup the parent supplies fresh lists. The worker can read a live thread's token through the handle it acquired before tightening access. The parent keeps only wait and termination rights on the worker process.
- A failed exchange closes the transport. Linux can terminate a worker through a pidfd acquired at spawn. The Unix fallback uses cooperative shutdown and collects a late exit. `Worker::end` tells the caller whether the worker ended within the shutdown deadline.
- Three fuzz targets cover worker settings, the isolation fields of startup reports and encoded keystrokes. The Linux coverage run includes the integration programs and their worker processes. The tests distinguish a skipped subcase from one that ran. [Coverage](docs/COVERAGE.md) · [Audit history](https://github.com/hobby-eng/secret-protection-core/blob/main/docs/audits/README.md)
