# Check of AUD-086

It shows BLD001 of [AUD-086](../../../0.5.0.md#aud-086), at the audited commit `8ef52aa1d7fef64f19c374b7750620205991fa0c` and after the fix. The other findings are shown by tests of the crate, which the record names.

`rxvt-lines.sh` gives the fuzz target `editor` four typed lines: the keys Shift+Home, Shift+Delete and Shift+F11 as the terminal rxvt sends them, and two answers of a terminal about its modes, each in UTF-8 and in UTF-16. The target compares the line that the crate reads with the one its model reads. The script needs Linux x86-64, a nightly toolchain with `cargo-fuzz` 0.13 and Python 3, uses synthetic keys and writes only below `target/aud086`.

```sh
docs/audits/harnesses/0.5.0/AUD-086/rxvt-lines.sh
```

| | At `8ef52aa` | After the fix |
| --- | --- | --- |
| `report-utf-8`, `report-utf-16-le` | read alike | read alike |
| `rxvt-utf-8`, `rxvt-utf-16-le` | read differently | read alike |
| Exit code | 1 | 0 |

`NIGHTLY` names another toolchain, such as `nightly-2026-12-19`, and `FOLDER` another folder for what it writes.
