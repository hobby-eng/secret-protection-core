# Security audits

One record per version holds every audit of that version: the audits in order, the register of every finding with its fix and its verification, and each audit's report. Each record has a JSON twin in [json](json/), and the scripts the audits ran are in [harnesses](harnesses/), by version and audit. Each audit's own evidence (`AUD-NNN-evidence/`) stays local and is not committed.

Reports keep the paths of the day they were written: an `AUD-NNN-<date>.md` report and its JSON are now a section of its version's record and a round of its JSON, `HISTORY.md` is now the register and the notes of the 0.1.0, 0.1.1 and 0.2.0 records, and `AUD-NNN-harnesses/` is now `harnesses/<version>/AUD-NNN/`. Their links to a line of a file lead to the commit the audit reviewed, as the file has changed since.

| Audit | Version | Completed (UTC) | Reviewed commit | Audit verdict | Findings now |
| --- | --- | --- | --- | --- | --- |
| [AUD-001](0.1.0.md#aud-001) | [0.1.0](0.1.0.md) | 2026-11-15 | `8081d01` | NOT RECORDED | All 22 fixed; 15 verified |
| [AUD-002](0.1.0.md#aud-002) | [0.1.0](0.1.0.md) | 2026-11-15 | `8081d01` | NOT RECORDED | All 6 fixed; 5 verified |
| [AUD-003](0.1.0.md#aud-003) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED | All 7 fixed; 6 verified |
| [AUD-004](0.1.0.md#aud-004) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED | All 4 fixed; 2 verified |
| [AUD-005](0.1.0.md#aud-005) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED | Fixed |
| [AUD-006](0.1.0.md#aud-006) | [0.1.0](0.1.0.md) | 2026-11-15 | `c57018a` | NOT RECORDED | All 6 fixed; 4 verified |
| [AUD-007](0.1.0.md#aud-007) | [0.1.0](0.1.0.md) | 2026-11-15 | `c57018a` | NOT RECORDED | No findings |
| [AUD-008](0.1.0.md#aud-008) | [0.1.0](0.1.0.md) | 2026-11-15 | `2f28cb3` | NOT RECORDED | 2 fixed and verified, 1 accepted |
| [AUD-009](0.1.0.md#aud-009) | [0.1.0](0.1.0.md) | 2026-11-15 | `0b0aa7f` | NOT RECORDED | 5 fixed and verified, 3 accepted |
| [AUD-010](0.1.0.md#aud-010) | [0.1.0](0.1.0.md) | 2026-11-15 | `39e462e` | NOT RECORDED | All 11 fixed and verified |
| [AUD-011](0.1.0.md#aud-011) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED | 3 fixed and verified, 2 accepted |
| [AUD-012](0.1.0.md#aud-012) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED | Fixed and verified |
| [AUD-013](0.1.0.md#aud-013) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED | 4 fixed and verified, 2 accepted |
| [AUD-014](0.1.0.md#aud-014) | [0.1.0](0.1.0.md) | 2026-11-15 | `fb2a6d3` | NOT RECORDED | 16 fixed and verified, 3 accepted |
| [AUD-015](0.1.0.md#aud-015) | [0.1.0](0.1.0.md) | 2026-11-15 | `fb2a6d3` | NOT RECORDED | No findings |
| [AUD-016](0.1.1.md#aud-016) | [0.1.1](0.1.1.md) | 2026-11-24 | `fcca0b2` | NOT RECORDED | 34 fixed (1 verified), 1 accepted |
| [AUD-017](0.2.0.md#aud-017) | [0.2.0](0.2.0.md) | 2026-11-25 | `a0fad15` | HOLD | 63 fixed (51 verified), 3 accepted |
| [AUD-018](0.2.0.md#aud-018) | [0.2.0](0.2.0.md) | 2026-11-25 | `cd06231` | HOLD | All 12 fixed; 9 verified |
| [AUD-019](0.2.0.md#aud-019) | [0.2.0](0.2.0.md) | 2026-11-25 | `de56be8` | STOPPED | None filed |
| [AUD-020](0.2.0.md#aud-020) | [0.2.0](0.2.0.md) | 2026-11-25 | `5cea35f` | STOPPED | None filed |
| [AUD-021](0.2.0.md#aud-021) | [0.2.0](0.2.0.md) | 2026-11-25 | `5cea35f` | FAIL | All 9 fixed and verified |
| [AUD-022](0.2.0.md#aud-022) | [0.2.0](0.2.0.md) | 2026-11-25 | `2c312c6` | FAIL | All 10 fixed; 7 verified |
| [AUD-023](0.2.0.md#aud-023) | [0.2.0](0.2.0.md) | 2026-11-26 | `d54e1db` | FAIL | All 8 fixed; 5 verified |
| [AUD-024](0.2.0.md#aud-024) | [0.2.0](0.2.0.md) | 2026-11-26 | `d54e1db` | INCOMPLETE | All 20 fixed; 9 verified |
| [AUD-025](0.2.0.md#aud-025) | [0.2.0](0.2.0.md) | 2026-11-26 | `e2a78d1` | INCOMPLETE | All 4 fixed and verified |
| [AUD-026](0.3.0.md#aud-026) | [0.3.0](0.3.0.md) | 2026-11-27 | `d409b76` | FAIL | All 18 fixed; 9 verified |
| [AUD-027](0.3.0.md#aud-027) | [0.3.0](0.3.0.md) | 2026-11-27 | `2e005ae` | FAIL | All 22 fixed; 7 verified |
| [AUD-028](0.3.0.md#aud-028) | [0.3.0](0.3.0.md) | 2026-11-27 | `1c37f67` | FAIL | All 16 fixed; 6 verified |
| [AUD-029](0.3.0.md#aud-029) | [0.3.0](0.3.0.md) | 2026-11-27 | `9966e16` | FAIL | All 18 fixed; 11 verified |
| [AUD-030](0.3.0.md#aud-030) | [0.3.0](0.3.0.md) | 2026-11-27 | `9e834f2` | FAIL | All 12 fixed; 5 verified |
| [AUD-031](0.3.0.md#aud-031) | [0.3.0](0.3.0.md) | 2026-11-27 | `b3ae239` | FAIL | All 10 fixed; 5 verified |
| [AUD-032](0.3.0.md#aud-032) | [0.3.0](0.3.0.md) | 2026-11-28 | `145ed8a` | FAIL | All 13 fixed; 6 verified |
| [AUD-033](0.3.0.md#aud-033) | [0.3.0](0.3.0.md) | 2026-11-29 | `c3b6313`, `ed00ea9`, `96e4fdb` | INCOMPLETE | All 4 fixed; 3 verified |
| [AUD-034](0.3.0.md#aud-034) | [0.3.0](0.3.0.md) | 2026-11-29 | `96e4fdb` | INCOMPLETE | All 2 fixed and verified |
| [AUD-035](0.3.0.md#aud-035) | [0.3.0](0.3.0.md) | 2026-11-29 | `96e4fdb` + dirty diff `22764f5e` | INCOMPLETE | Fixed and verified |
| [AUD-036](0.3.0.md#aud-036) | [0.3.0](0.3.0.md) | 2026-11-29 | `24da405` | FAIL | All 11 fixed; 8 verified |
| [AUD-037](0.3.0.md#aud-037) | [0.3.0](0.3.0.md) | 2026-11-30 | `4acca1a` | FAIL | Fixed and verified |
| [AUD-038](0.3.0.md#aud-038) | [0.3.0](0.3.0.md) | 2026-11-30 | `5616745` | FAIL | No findings |
| [AUD-039](0.3.0.md#aud-039) | [0.3.0](0.3.0.md) | 2026-11-30 | `a10f5de` | FAIL | No findings |
| [AUD-040](0.3.0.md#aud-040) | [0.3.0](0.3.0.md) | 2026-11-30 | `90fa1d8` | INCOMPLETE | No findings |
| [AUD-041](0.3.1.md#aud-041) | [0.3.1](0.3.1.md) | 2026-11-30 | `be8f098` | FAIL | All 3 fixed and verified |
| [AUD-042](0.3.1.md#aud-042) | [0.3.1](0.3.1.md) | 2026-11-30 | `2ccf030` | INCOMPLETE | Fixed |
| [AUD-043](0.4.0.md#aud-043) | [0.4.0](0.4.0.md) | 2026-12-05 | `d0ad644` | FAIL | All 11 fixed; 8 verified |
| [AUD-044](0.4.0.md#aud-044) | [0.4.0](0.4.0.md) | 2026-12-05 | `2ffda41` | FAIL | All 3 fixed and verified |
| [AUD-045](0.4.0.md#aud-045) | [0.4.0](0.4.0.md) | 2026-12-05 | `4960956` | FAIL | All 19 fixed; 18 verified |
| [AUD-046](0.4.0.md#aud-046) | [0.4.0](0.4.0.md) | 2026-12-05 | `4960956` | FAIL | All 2 fixed and verified |
| [AUD-047](0.4.0.md#aud-047) | [0.4.0](0.4.0.md) | 2026-12-05 | `6b09f8b` | PASS | All 7 fixed; 3 verified |
| [AUD-048](0.4.0.md#aud-048) | [0.4.0](0.4.0.md) | 2026-12-06 | `cdf87d0` | FAIL | All 15 fixed; 12 verified |
| [AUD-049](0.4.0.md#aud-049) | [0.4.0](0.4.0.md) | 2026-12-06 | `9cd061c` | FAIL | 5 fixed (2 verified), 1 accepted |
| [AUD-050](0.4.0.md#aud-050) | [0.4.0](0.4.0.md) | 2026-12-06 | `0bfe11c` | FAIL | All 7 fixed; 5 verified |
| [AUD-051](0.4.0.md#aud-051) | [0.4.0](0.4.0.md) | 2026-12-06 | `4429e40` | FAIL | All 10 fixed; 8 verified |
| [AUD-052](0.4.0.md#aud-052) | [0.4.0](0.4.0.md) | 2026-12-06 | `e3e4b5d` | FAIL | All 8 fixed and verified |
| [AUD-053](0.4.0.md#aud-053) | [0.4.0](0.4.0.md) | 2026-12-06 | `f762839` | INCOMPLETE | All 8 fixed and verified |
| [AUD-054](0.4.0.md#aud-054) | [0.4.0](0.4.0.md) | 2026-12-06 | `b8a9113` | INCOMPLETE | All 5 fixed and verified |
| [AUD-055](0.4.0.md#aud-055) | [0.4.0](0.4.0.md) | 2026-12-06 | `bb3cb50` | INCOMPLETE | All 3 fixed and verified |
| [AUD-056](0.4.0.md#aud-056) | [0.4.0](0.4.0.md) | 2026-12-06 | `bb3cb50` | FAIL | All 4 fixed and verified |
| [AUD-057](0.4.0.md#aud-057) | [0.4.0](0.4.0.md) | 2026-12-06 | `498c0a0` | FAIL | 6 fixed (4 verified), 1 deferred |
| [AUD-058](0.4.0.md#aud-058) | [0.4.0](0.4.0.md) | 2026-12-06 | `f1e2c0f` | INCOMPLETE | All 3 fixed |
| [AUD-059](0.4.1.md#aud-059) | [0.4.1](0.4.1.md) | 2026-12-07 | `0023b7a` | INCOMPLETE | All 4 fixed |
| [AUD-060](0.5.0.md#aud-060) | [0.5.0](0.5.0.md) | 2026-12-16 | `85881f7` | FAIL | One Medium fixed in `fabfd76` and verified by the run of the tag |
| [AUD-061](0.5.0.md#aud-061) | [0.5.0](0.5.0.md) | 2026-12-17 | `2a53fdc` | FAIL | One Medium withdrawn |
| [AUD-062](0.5.0.md#aud-062) | [0.5.0](0.5.0.md) | 2026-12-20 | `3c64399` | STOPPED | No findings |
| [AUD-063](0.5.0.md#aud-063) | [0.5.0](0.5.0.md) | 2026-12-20 | `3c64399` | FAIL | All 27 fixed and verified |
| [AUD-064](0.5.0.md#aud-064) | [0.5.0](0.5.0.md) | 2026-12-20 | `3c64399` | FAIL | All 11 verified; BLD001 and BLD002, reopened by AUD-068, by AUD-070 |
| [AUD-065](0.5.0.md#aud-065) | [0.5.0](0.5.0.md) | 2026-12-21 | `3c64399` | FAIL | All 8 fixed and verified |
| [AUD-066](0.5.0.md#aud-066) | [0.5.0](0.5.0.md) | 2026-12-21 | `f526680` | FAIL | All 5 fixed and verified |
| [AUD-067](0.5.0.md#aud-067) | [0.5.0](0.5.0.md) | 2026-12-21 | `6a852d5` | FAIL | All 6 fixed and verified |
| [AUD-068](0.5.0.md#aud-068) | [0.5.0](0.5.0.md) | 2026-12-21 | `a7b2e9f` | FAIL | All 20 verified; DOC003 by AUD-074 |
| [AUD-069](0.5.0.md#aud-069) | [0.5.0](0.5.0.md) | 2026-12-21 | `e312eef` | FAIL | All 7 fixed and verified |
| [AUD-070](0.5.0.md#aud-070) | [0.5.0](0.5.0.md) | 2026-12-21 | `fb0bbd8` | FAIL | All 9 fixed and verified |
| [AUD-071](0.5.0.md#aud-071) | [0.5.0](0.5.0.md) | 2026-12-21 | `b825a69` | FAIL | All 4 fixed and verified |
| [AUD-072](0.5.0.md#aud-072) | [0.5.0](0.5.0.md) | 2026-12-22 | `c4b1ab9` | FAIL | All 13 verified by AUD-074 |
| [AUD-073](0.5.0.md#aud-073) | [0.5.0](0.5.0.md) | 2026-12-22 | `c4b1ab9` | FAIL | All 18 verified by AUD-074 |
| [AUD-074](0.5.0.md#aud-074) | [0.5.0](0.5.0.md) | 2026-12-22 | `da1b18f` | FAIL | All 16 verified, DOC010 in the release commit `af9e0ff` |
| [AUD-075](0.5.0.md#aud-075) | [0.5.0](0.5.0.md) | 2026-12-23 | `f80b51f` | FAIL | All 34 verified after the fixes |
| [AUD-076](0.5.0.md#aud-076) | [0.5.0](0.5.0.md) | 2026-12-23 | `5060160` | FAIL | All 24 verified after the fixes |
| [AUD-077](0.5.0.md#aud-077) | [0.5.0](0.5.0.md) | 2026-12-23 | `bd235ba` | FAIL | All 22 verified after the fixes |
| [AUD-078](0.5.0.md#aud-078) | [0.5.0](0.5.0.md) | 2026-12-24 | `22375f4` | FAIL | All 10 verified after the fixes |
| [KIMI-AUD-079](0.5.0.md#aud-079) | [0.5.0](0.5.0.md) | 2026-12-24 | `22375f4` | FAIL | One verified after the fix |
| [AUD-080](0.5.0.md#aud-080) | [0.5.0](0.5.0.md) | 2026-12-24 | `6ac66b6` | FAIL | All 9 verified after the fixes |
| [AUD-081](0.5.0.md#aud-081) | [0.5.0](0.5.0.md) | 2026-12-24 | `6ac66b6` with the repairs after AUD-080 | FAIL | All 15 verified after the fixes |
| [AUD-082](0.5.0.md#aud-082) | [0.5.0](0.5.0.md) | 2026-12-25 | `8203e2f` | FAIL | All 23 verified after the fixes, 3 on network folders in CI |
| [AUD-083](0.5.0.md#aud-083) | [0.5.0](0.5.0.md) | 2026-12-25 | `a34da96` | FAIL | All 7 verified after the fixes |
| [AUD-084](0.5.0.md#aud-084) | [0.5.0](0.5.0.md) | 2026-12-25 | `8ef52aa` | NOT RECORDED | No findings filed: it corrected the texts itself |
| [KIMI-AUD-085](0.5.0.md#aud-085) | [0.5.0](0.5.0.md) | 2026-12-25 | `8ef52aa` | STOPPED | 4 verified after the fixes, including 2 on Windows in AUD-087; 1 not reproduced |
| [AUD-086](0.5.0.md#aud-086) | [0.5.0](0.5.0.md) | 2026-12-25 | `8ef52aa` | FAIL | All 9 verified after the fixes |
| [AUD-087](0.5.0.md#aud-087) | [0.5.0](0.5.0.md) | 2026-12-25 | `83e6c12` | INCOMPLETE | All 13 verified after the fixes, BLD003 on Windows in CI |
| [KIMI-AUD-088](0.5.0.md#aud-088) | [0.5.0](0.5.0.md) | 2026-12-26 | `21d69a0` | FAIL | All 4 verified after the fixes |
| [AUD-089](0.5.0.md#aud-089) | [0.5.0](0.5.0.md) | 2026-12-26 | `923feab` | FAIL | All 22 verified after the fixes |
| [AUD-090](0.5.0.md#aud-090) | [0.5.0](0.5.0.md) | 2026-12-27 | `f2a645d` | FAIL | All 16 verified after the fixes. Functional review only. |
| [AUD-091](0.5.0.md#aud-091) | [0.5.0](0.5.0.md) | 2026-12-27 | `8aa1c0b` | FAIL | All 17 verified after the fixes. Functional review only. |
| [AUD-092](0.5.0.md#aud-092) | [0.5.0](0.5.0.md) | 2026-12-28 | `74d9327` with the fixes after AUD-091 | FAIL | All 16 verified after the fixes. Functional review only. |
| [AUD-093](0.5.0.md#aud-093) | [0.5.0](0.5.0.md) | 2026-12-28 | `74d9327` with the fixes after AUD-092 | FAIL | All 29 verified after the fixes. Functional review only. |
| [AUD-094](0.5.0.md#aud-094) | [0.5.0](0.5.0.md) | 2026-12-28 | `7b3dcdb` | FAIL | All 33 fixed: 21 verified by AUD-095 and one by AUD-096; the other 11 passed on the systems they are about and are still to verify. Functional review only. CI passed all 12 jobs. |
| [AUD-095](0.5.0.md#aud-095) | [0.5.0](0.5.0.md) | 2026-12-28 | `2f48c6c` + local changes | FAIL | All 10 and AUD-094-BLD012 fixed: 8 verified by AUD-096 and one by AUD-106-R1; the other 2 passed on Windows and are still to verify. Functional review only. |
| [AUD-096](0.5.0.md#aud-096) | [0.5.0](0.5.0.md) | 2026-12-28 | `2f48c6c` + local changes | FAIL | All 17 fixed: 13 verified by AUD-097 and one by AUD-106-R1; the other 3 passed on Windows and are still to verify. Functional review only. |
| [AUD-097](0.5.0.md#aud-097) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | FAIL | All 29 fixed: 3 verified by AUD-098, 26 read as closed by AUD-099 and still to verify. |
| [AUD-098](0.5.0.md#aud-098) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | FAIL | All 14 fixed: 2 verified by AUD-106-R1, 12 read as closed by AUD-099 and still to verify. |
| [AUD-099](0.5.0.md#aud-099) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | FAIL | All 18 fixed: 3 verified by AUD-106-R1, 15 read as closed by AUD-100 and still to verify. |
| [AUD-100](0.5.0.md#aud-100) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | FAIL | All 19 fixed: 3 verified by AUD-106-R1, 16 read by AUD-101 and still to verify. |
| [AUD-101](0.5.0.md#aud-101) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | INCOMPLETE | All 9 fixed: read by AUD-102 and still to verify. |
| [AUD-101-R1](0.5.0.md#aud-101-r1) | [0.5.0](0.5.0.md) | 2026-12-29 | `2f48c6c` + local changes | INCOMPLETE | All 14 further findings fixed, 9 of them verified, 7 by AUD-102 and 2 after AUD-106-R1; AUD-101-FUN002 corrected again. |
| [AUD-102](0.5.0.md#aud-102) | [0.5.0](0.5.0.md) | 2026-12-29 | `aef939a` + local changes | INCOMPLETE | 10 verified, 8 fixed. |
| [AUD-103](0.5.0.md#aud-103) | [0.5.0](0.5.0.md) | 2026-12-30 | `e8aec16` | FAIL | All 16 verified. |
| [AUD-104](0.5.0.md#aud-104) | [0.5.0](0.5.0.md) | 2026-12-30 | `1cdb561` | FAIL | All 21 verified. Additional findings are listed under R1 and R2. |
| [AUD-104-R1](0.5.0.md#aud-104-r1) | [0.5.0](0.5.0.md) | 2026-12-30 | `ac6b85d` | FAIL | R1 reopened ten items and added nine. R2 verified all nine additions, including both blockers. |
| [AUD-104-R2](0.5.0.md#aud-104-r2) | [0.5.0](0.5.0.md) | 2026-12-30 | `586d9a7` | PASS | 13 of 19 verified. Six remain open and one earlier omission was found. All seven are Low, fixed since and verified by AUD-106-R1. |
| [AUD-106](0.5.0.md#aud-106) | [0.5.0](0.5.0.md) | 2026-12-30 | `586d9a7` + local changes | FAIL | The one that blocked is fixed in the texts and verified by AUD-106-R2; the other 17 wait for the next version and block nothing. |
| [AUD-106-R1](0.5.0.md#aud-106-r1) | [0.5.0](0.5.0.md) | 2026-12-30 | `586d9a7` + local changes | FAIL | All 19 earlier repairs verified. One new Low finding, in a test, waits for the next version. FAIL for the finding of AUD-106 that blocked, repaired since. |
| [AUD-106-R2](0.5.0.md#aud-106-r2) | [0.5.0](0.5.0.md) | 2026-12-30 | `51dbabc` | PASS | The repair of AUD-106-FUN001 verified. One new Low finding, on wording, waits for the next version and blocks nothing. |

Each record's register gives finding IDs, fix commits and verification; the 0.1.0 and 0.2.0 records also list corrections to older reports. The [native CI run of 0.1.1](https://github.com/hobby-eng/secret-protection-core/actions/runs/43745920704) covered Linux x86-64, Linux ARM64, macOS and Windows. The [native CI run of 0.2.0](https://github.com/hobby-eng/secret-protection-core/actions/runs/45691047894) covered them at `ccec213`, after the fixes of what the first native runs found: [Native verification of 0.2.0](0.2.0.md#native-verification-of-020). The [native CI run of 0.5.0](https://github.com/hobby-eng/secret-protection-core/actions/runs/50167303177) covered every runner of the matrix at `c22b902`, after the fixes of what the first native runs found: [Native verification of 0.5.0](0.5.0.md#native-verification-of-050).
