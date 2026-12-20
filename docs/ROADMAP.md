# Roadmap

What is planned, in rough order. Done items move to the [changelog](../CHANGELOG.md).

## When stable Rust allows it

Hardware protection of return addresses on Linux and macOS, which the compiler has to build in:
on x86-64 Linux a CET shadow stack, which glibc turns on only for a program and libraries marked
for it (`-Z cf-protection`), and on ARM64 Linux, Android and macOS pointer authentication and
branch target identification (`-Z branch-protection=pac-ret,bti`). Both flags are nightly-only
today. At each release, check whether they are stable; once they are, build and test this crate
with them, say in docs/TECHNICAL.md what a program has to set, and have the programs that use it
build with them. On Windows the crate asks for these protections itself, but they guard only code
built for them, as Windows' own DLLs are; the same flags bring a program's own Rust code under them.

## Later

Runtime tests on an ARM64 Android device or emulator and on an iOS device, where a runner can run
them.
