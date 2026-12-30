# Texts and byte strings the library puts together

Each row is a text or byte string that the library builds from several parts and that someone reads
apart again: the library itself, the operating system, another program or a person. The question is
always the same: can a part that comes from outside (a caller, a file's name, another program) reach
over into the next part, or can two different inputs give the same text? "Outside" names the parts
that the library does not make itself. Lines are those of the source that was audited.

This is the first half of the check. The second half, a table of every conversion between integer
types, is not made yet.

## Hashing

The library hashes no secret and no message, so there is no hashed input to keep apart by a domain.
Among the 22 packages of `Cargo.lock` none is a hash library. What is built for a user computes a hash
in two places, both to make a name:

- `src/files.rs:937`: the standard library's keyed hasher, here a source of random numbers, for the
  name of a private folder (row 7).
- `src/os/windows/worker.rs:655`: a 64-bit FNV-1a digest of the program's path (row 10).

Two more places are built for the library's own tests alone, where a made-up number stands for a
file's: `src/os/files/mount.rs:405` and `src/os/windows/folder.rs:551`.

## Between a program and its worker

| # | Text (written, read) | Parts | Outside | What keeps the parts apart | Verdict |
| --- | --- | --- | --- | --- | --- |
| 1 | A worker's setting on Unix (`src/worker.rs:318`, `:677`), in an environment variable (`src/os/unix/worker.rs:325`) | the options as a decimal number, `,`, the terminal flag | none, but whoever starts the program can set the variable to any text | The reader takes digits only, no sign and no leading zero, only bits an option has, `0` or `1`, and nothing after it: one text for each setting. The variable refuses a NUL byte. | holds, by reading; proved for every text of 3 or 4 characters |
| 2 | The setting on Windows (`src/os/windows/worker.rs:100`; `src/worker.rs:704`, `src/os/windows/worker.rs:1250`) | row 1, `,`, the pipe's name, `,`, a random number | none | The name and the number have one length and lowercase hexadecimal digits; anything else is refused. | holds, by reading |
| 3 | The start-up report (`src/worker.rs:766`, `:650`) | one byte for each of 25 protections, one byte that says whether the start was clean | the worker's process | Fixed places. An unknown outcome, a strange bit or another last byte refuses the whole report. | holds; proved for all 2^208 texts |
| 4 | A request and an answer (`src/worker.rs:491`, `:809`; `:778`, `:564`) | four bytes of length, then the content | the content, any bytes | The length comes first and is exact, so the content is never searched for an end. 4 GiB or more is refused before anything is sent. A length above the reader's limit is refused before the content is read. After any failed or cut exchange the worker is given up, so a rest is never read as the next frame. | holds, by reading |
| 5 | The start on Windows: a random number, then twice a tag and a list of thread numbers (`src/os/windows/worker.rs:192`, `:1288`; `src/os/windows/threads.rs:31`; `src/worker.rs:594`) | 16 bytes; 4 bytes; a count and that many numbers of 4 bytes | none | Every part has a fixed length or a count before it. The list must rise, without 0 and without a number twice, so one set of threads has one text. | holds, by reading; the list proved for up to two numbers |
| 6 | A key typed into a window (`src/input.rs:196`, `:216`) | a tag, then for a character its UTF-8 bytes | the character | The tag tells the kind, and after it comes exactly one character or nothing. | holds; proved for every key, and for every text of up to 6 bytes |

## Names the library gives

| # | Name (made) | Parts | Outside | What keeps the parts apart | Verdict |
| --- | --- | --- | --- | --- | --- |
| 7 | The private folder of a save, `.staging-` and 16 digits (`src/files.rs:937`) | 64 random bits | none | One length. It is only ever made new; where the name is taken, another is drawn (`:955`). The library never looks for a folder by this pattern: it finds what it made by the open folder and the file's identity, so a file of the user's with such a name is not taken for its own. | holds, by reading |
| 8 | A trial file on Apple's systems (`src/os/apple.rs:623`) | process number, `-`, 64 random bits | none | One length after the process number; only ever made new. | holds, by reading |
| 9 | A worker's pipe on Windows (`src/os/windows/worker.rs:424`) | process number, `.`, 128 random bits | none | Fixed lengths; the first instance only, so a taken name is refused. | holds, by reading |
| 10 | The container and the lock of a program's workers on Windows (`src/os/windows/worker.rs:655`) | a 64-bit digest of the program's path | the path | Nothing: two paths can have one digest, and such a pair can be made on purpose. It gains nothing: a program of the same user may use any container by its name; the parent takes no other process at the pipe than the one it started, and the worker no parent that does not know the random number of row 2. | not one to one, and nothing rests on it |
| 11 | The scope without swap on Linux (`src/swap.rs:384`) | process number, `-`, the time in nanoseconds | none | Digits around a `-`. | holds, by reading |
| 12 | A path or a name from the caller, as the system takes it (`src/os/files.rs:142`, `src/os/windows/folder.rs:56`, `src/os/windows/place.rs:615`) | the path | the path | It is passed on whole; a NUL, which would cut it short, is refused. On Windows so is a name with a `:`, which would name a stream of another file, or with a dot or a space at its end, which Windows would drop (`src/os/windows/place.rs:935`). | holds, by reading |

## Strings for the system and for other programs

| # | String (made) | Parts | Outside | What keeps the parts apart | Verdict |
| --- | --- | --- | --- | --- | --- |
| 13 | The call of `systemd-inhibit` (`src/os/linux/awake.rs:51`) | who asks, why | the program's name, the caller's reason | Each is one argument of its own behind a fixed `--who=` or `--why=`, and no shell reads them, so a reason that looks like an option stays a reason. A NUL byte fails the start. | holds, by reading |
| 14 | The same on macOS and Windows (`src/os/apple/awake.rs:141`, `src/os/windows/awake.rs:37`) | the reason | the reason | A NUL, which would cut it short, is refused. | holds, by reading |
| 15 | The restart without swap through `systemd-run` (`src/swap.rs:311`, `:351`, `:384`) | options, `--`, the program and its own arguments; a marker variable | the arguments, the marker's name | Nothing after `--` is read as an option. A `$` in an argument stays as it is: a first scope shows whether the option for that is needed. A marker that is empty or holds `=` or a NUL is refused. | holds, by reading |
| 16 | A worker's command line and environment on Windows (`src/os/windows/worker.rs:964`, `:927`) | the program's path in quotes; five variables, each ended by a NUL | the path; the values of four system variables | Windows allows no quote in a path, and the path is also given on its own. The names are fixed, and a value of the environment cannot hold a NUL. | holds, by reading |
| 17 | The sandbox rules on Apple's systems (`src/os/apple.rs:186`) | paths of granted folders and of the program's own terminal, each in quotes | the paths | A folder's path with a quote, a backslash or bytes that are not UTF-8 is refused (`:550`); a terminal's name may have letters, digits, `.`, `_` and `-` only (`:235`). | holds, by reading |
| 18 | Access lists on Windows (`src/os/windows/worker.rs:431`, `src/os/windows/folder.rs:240`, `src/os/windows.rs:345`) | rights and identities | none | The identities are texts Windows makes of numbers: `S`, digits and `-`. | holds, by reading |

## Texts for a person

| # | Text (made) | Parts | Outside | What keeps the parts apart | Verdict |
| --- | --- | --- | --- | --- | --- |
| 19 | A file's name made safe to show, `displayable` and `displayable_os` (`src/display.rs:17`, `:33`) | characters, escapes `\u{…}` and `\x{…}` | the whole text | A backslash that would start an escape is escaped itself (`:100`), so every `\u{` and `\x{` in the result is an escape and the text can be read back. The documentation promises that no two texts come out the same. | holds, by reading |
| 20 | The error texts of a save (`src/files.rs:122`, `src/os/files.rs:115`) | fixed words, a path | the path | Nothing: the path stands there as it is, line breaks and control characters included. It is the path that the caller gave, or one beside it, and the guides promise nothing else; a program that saves under names from outside shows the error's text through `displayable` too. | not kept apart, for a person alone |

## Texts of the system that hold a name from outside

| # | Text (read) | The name in it | What keeps it apart | Verdict |
| --- | --- | --- | --- | --- |
| 21 | `/proc/…/stat` (`src/os/unix/job.rs:61`) | the program's name in parentheses, any bytes | Read from the last `)`, after which only a letter and numbers come. | holds; `kernel_texts.py` |
| 22 | `/proc/self/cgroup` (`src/swap.rs:790`) | the group's path, last in its line | Only the first two `:` part the line. The kernel allows no line break in a group's name; a second record of the same kind refuses the text. | holds, by reading |
| 23 | `/proc/self/mountinfo` (`src/swap.rs:840`, `:886`) | two paths | The kernel writes a space, tab, line break and backslash in them as numbers, which are read back; any other escape refuses the text. | holds, by reading |
| 24 | `/proc/self/smaps` and `maps` (`src/os/linux/mappings.rs:101`, `src/os/linux/stack.rs:308`) | a file's path, last in its line | The kernel writes a line break in it as a number. A file's path starts with `/`, so none reads as `[stack]`. | holds; `kernel_texts.py` |
| 25 | `/proc/self/status` (`src/memory.rs:197`, `src/os/linux.rs:1048`) | the thread's name, in the first line | The kernel writes a line break in it as `\n`, so it starts no line of its own. | holds; `kernel_texts.py` |
| 26 | The list of page files on Windows (`src/swap.rs:174`) | each file's path, followed by two sizes in one of the two lists | A NUL ends each entry; up to two numbers at its end are taken for the sizes. An entry without sizes whose name ends in a space and digits would lose them, in the text shown to a person alone. | holds for what Windows writes |
| 27 | `/proc/swaps` (`src/swap.rs:1309`, `:1345`) | the path of a swap file or device, first in its line | The kernel writes a space, tab, line break and backslash in it as numbers, which are read back. A line that has not five fields, or another escape, refuses the text. | holds, by reading |
| 28 | The text of an encrypted device under `/sys` (`src/swap.rs:1399`), `CRYPT-LUKS2-…-name` | the device's name, last | The kind stands before it, at a fixed place. Only the computer's administrator makes such a device. | holds, by reading |
| 29 | `/proc/self/net/dev` and `route` (`src/os/linux.rs:1161`) | a network interface's name, first in its line | The first `:` ends it, and the kernel allows none in it. The reader takes Unicode spaces off as well, so the name `lo` with such a space after it would pass for the loopback's. It gains nothing: the list counts only in a namespace that the process has just made for itself, and the administrator alone can bring an interface there. | holds, by reading |
| 30 | A file's path by its device on Windows, `\Device\HarddiskVolume3\…` (`src/os/windows/folder.rs:348`) | the path after the device's name | A backslash must follow the device's name, so volume 1 is not taken for the start of volume 10. | holds, by reading |

## Result

In no text that a program reads can a part from outside reach over into the next one, and no reader
takes two different texts for one meaning. There are two exceptions, and nothing rests on either: the
digest of row 10 is not one to one, and the error texts of row 20, which a person reads, show a path
as it is. "By reading" means that the code was followed line by line and nothing was run for it here.
Rows 1 to 6, 19 and 22 to 26 also have fuzz targets of the project's own (`fuzz/`), which this check
did not repeat.

For rows 21, 24 and 25, `kernel_texts.py` gave a thread and a mapped file such names on Linux 7.0 and
looked how the kernel writes them.

What this cannot show: rows 22, 23 and 27 to 29 rest on what the Linux kernel is known to write and to
allow, rows 26 and 30 on what Windows writes, and rows 13, 15, 17 and 18 on how the other program
reads its input; none of that was tried here. Another kernel may write rows 21, 24 and 25 otherwise.
