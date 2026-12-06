# AUD-037 reproduction

These read-only commands support [AUD-037](../../../0.3.0.md#aud-037), the V2 audit of `4acca1a94fda619c259efba031d52cbc73ad0c87`. They require the authoritative checkout at that snapshot, Git, GNU coreutils, Bash and GNU objdump. The shell file only invokes those tools; it contains no alternate implementation of the library.

From the repository root:

```sh
bash docs/audits/harnesses/0.3.0/AUD-037/reproduce.sh manifest
bash docs/audits/harnesses/0.3.0/AUD-037/reproduce.sh stack target/release/deps/secret_protection_core-a6ea5cec96eb3610
```

The first command hashes the 55 source inputs named by `docs/COVERAGE.md`. On the audited bytes it prints `72bc5c6163e278e668dc5bb84c0ee4b01b8c77184404d6d624b53a63bee9ce29`, differing from the published measurement binding. The second prints the supplied binary's disassembly. Build with the pinned toolchain and `cargo test --locked --release` under the workspace resource cap if that binary is absent; use the binary path Cargo actually reports. The inspected binary's SHA-256 is `17cc60259847b4dd396b3a4b99a3f45d372519989344cc77b1fbc8370babca4d`.

Inspect `clear_steps` and `half_a_step_lower`, including return addresses and pushes. The audited x86-64 artifact consumes 4128 bytes per 4096-byte payload frame and 2080 bytes for the offset pass. For 32 payload frames, the lowest zeroized byte lies 134168 bytes below the call's original stack pointer, 3096 bytes beyond the reported 131072. This is evidence for the contract mismatch, not an invalid-write claim. Different compilers and targets require their own inspection.

All tests use synthetic inputs. Runtime commands, flags, exclusions, results and output hashes are recorded in the report's JSON twin. Raw logs and corpus files remain local in ignored evidence directories. Local fuzz runs use a 29-second interrupt and one-second kill grace; the shorter retries use a 10-second internal timer. No command here starts a hosted workflow, edits source, or performs a release.
