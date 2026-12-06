# Security audits

One record per version holds every audit of that version: the audits in order, the register of every finding with its fix and its verification, and each audit's report. Each record has a JSON twin in [json](json/), and the scripts the audits ran are in [harnesses](harnesses/), by version and audit. Each audit's own evidence (`AUD-NNN-evidence/`) stays local and is not committed.

Reports keep the paths of the day they were written: an `AUD-NNN-<date>.md` report and its JSON are now a section of its version's record and a round of its JSON, `HISTORY.md` is now the register and the notes of the 0.1.0, 0.1.1 and 0.2.0 records, and `AUD-NNN-harnesses/` is now `harnesses/<version>/AUD-NNN/`.

| Audit | Version | Completed (UTC) | Reviewed commit | Verdict |
| --- | --- | --- | --- | --- |
| [AUD-001](0.1.0.md#aud-001) | [0.1.0](0.1.0.md) | 2026-11-15 | `8081d01` | NOT RECORDED |
| [AUD-002](0.1.0.md#aud-002) | [0.1.0](0.1.0.md) | 2026-11-15 | `8081d01` | NOT RECORDED |
| [AUD-003](0.1.0.md#aud-003) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED |
| [AUD-004](0.1.0.md#aud-004) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED |
| [AUD-005](0.1.0.md#aud-005) | [0.1.0](0.1.0.md) | 2026-11-15 | `960647c` | NOT RECORDED |
| [AUD-006](0.1.0.md#aud-006) | [0.1.0](0.1.0.md) | 2026-11-15 | `c57018a` | NOT RECORDED |
| [AUD-007](0.1.0.md#aud-007) | [0.1.0](0.1.0.md) | 2026-11-15 | `c57018a` | NOT RECORDED |
| [AUD-008](0.1.0.md#aud-008) | [0.1.0](0.1.0.md) | 2026-11-15 | `2f28cb3` | NOT RECORDED |
| [AUD-009](0.1.0.md#aud-009) | [0.1.0](0.1.0.md) | 2026-11-15 | `0b0aa7f` | NOT RECORDED |
| [AUD-010](0.1.0.md#aud-010) | [0.1.0](0.1.0.md) | 2026-11-15 | `39e462e` | NOT RECORDED |
| [AUD-011](0.1.0.md#aud-011) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED |
| [AUD-012](0.1.0.md#aud-012) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED |
| [AUD-013](0.1.0.md#aud-013) | [0.1.0](0.1.0.md) | 2026-11-15 | `2747028` | NOT RECORDED |
| [AUD-014](0.1.0.md#aud-014) | [0.1.0](0.1.0.md) | 2026-11-15 | `fb2a6d3` | NOT RECORDED |
| [AUD-015](0.1.0.md#aud-015) | [0.1.0](0.1.0.md) | 2026-11-15 | `fb2a6d3` | NOT RECORDED |
| [AUD-016](0.1.1.md#aud-016) | [0.1.1](0.1.1.md) | 2026-11-24 | `fcca0b2` | NOT RECORDED |
| [AUD-017](0.2.0.md#aud-017) | [0.2.0](0.2.0.md) | 2026-11-25 | `a0fad15` | HOLD |
| [AUD-018](0.2.0.md#aud-018) | [0.2.0](0.2.0.md) | 2026-11-25 | `cd06231` | HOLD |
| [AUD-019](0.2.0.md#aud-019) | [0.2.0](0.2.0.md) | 2026-11-25 | `de56be8` | STOPPED |
| [AUD-020](0.2.0.md#aud-020) | [0.2.0](0.2.0.md) | 2026-11-25 | `5cea35f` | STOPPED |
| [AUD-021](0.2.0.md#aud-021) | [0.2.0](0.2.0.md) | 2026-11-25 | `5cea35f` | FAIL |
| [AUD-022](0.2.0.md#aud-022) | [0.2.0](0.2.0.md) | 2026-11-25 | `2c312c6` | FAIL |
| [AUD-023](0.2.0.md#aud-023) | [0.2.0](0.2.0.md) | 2026-11-26 | `d54e1db` | FAIL |
| [AUD-024](0.2.0.md#aud-024) | [0.2.0](0.2.0.md) | 2026-11-26 | `d54e1db` | INCOMPLETE |
| [AUD-025](0.2.0.md#aud-025) | [0.2.0](0.2.0.md) | 2026-11-26 | `e2a78d1` | INCOMPLETE |
| [AUD-026](0.3.0.md#aud-026) | [0.3.0](0.3.0.md) | 2026-11-27 | `d409b76` | FAIL |
| [AUD-027](0.3.0.md#aud-027) | [0.3.0](0.3.0.md) | 2026-11-27 | `2e005ae` | FAIL |
| [AUD-028](0.3.0.md#aud-028) | [0.3.0](0.3.0.md) | 2026-11-27 | `1c37f67` | FAIL |
| [AUD-029](0.3.0.md#aud-029) | [0.3.0](0.3.0.md) | 2026-11-27 | `9966e16` | FAIL |
| [AUD-030](0.3.0.md#aud-030) | [0.3.0](0.3.0.md) | 2026-11-27 | `9e834f2` | FAIL |
| [AUD-031](0.3.0.md#aud-031) | [0.3.0](0.3.0.md) | 2026-11-27 | `b3ae239` | FAIL |
| [AUD-032](0.3.0.md#aud-032) | [0.3.0](0.3.0.md) | 2026-11-28 | `145ed8a` | FAIL |
| [AUD-033](0.3.0.md#aud-033) | [0.3.0](0.3.0.md) | 2026-11-29 | `c3b6313`, `ed00ea9`, `96e4fdb` | INCOMPLETE |
| [AUD-034](0.3.0.md#aud-034) | [0.3.0](0.3.0.md) | 2026-11-29 | `96e4fdb` | INCOMPLETE |
| [AUD-035](0.3.0.md#aud-035) | [0.3.0](0.3.0.md) | 2026-11-29 | `96e4fdb` + dirty diff `22764f5e` | INCOMPLETE |
| [AUD-036](0.3.0.md#aud-036) | [0.3.0](0.3.0.md) | 2026-11-29 | `24da405` | FAIL |
| [AUD-037](0.3.0.md#aud-037) | [0.3.0](0.3.0.md) | 2026-11-30 | `4acca1a` | FAIL |
| [AUD-038](0.3.0.md#aud-038) | [0.3.0](0.3.0.md) | 2026-11-30 | `5616745` | FAIL |
| [AUD-039](0.3.0.md#aud-039) | [0.3.0](0.3.0.md) | 2026-11-30 | `a10f5de` | FAIL |
| [AUD-040](0.3.0.md#aud-040) | [0.3.0](0.3.0.md) | 2026-11-30 | `90fa1d8` | INCOMPLETE |
| [AUD-041](0.3.1.md#aud-041) | [0.3.1](0.3.1.md) | 2026-11-30 | `be8f098` | FAIL |
| [AUD-042](0.3.1.md#aud-042) | [0.3.1](0.3.1.md) | 2026-11-30 | `2ccf030` | INCOMPLETE |
| [AUD-043](0.4.0.md#aud-043) | [0.4.0](0.4.0.md) | 2026-12-05 | `d0ad644` | FAIL |
| [AUD-044](0.4.0.md#aud-044) | [0.4.0](0.4.0.md) | 2026-12-05 | `2ffda41` | FAIL |
| [AUD-045](0.4.0.md#aud-045) | [0.4.0](0.4.0.md) | 2026-12-05 | `4960956` | FAIL |
| [AUD-046](0.4.0.md#aud-046) | [0.4.0](0.4.0.md) | 2026-12-05 | `4960956` | FAIL |
| [AUD-047](0.4.0.md#aud-047) | [0.4.0](0.4.0.md) | 2026-12-05 | `6b09f8b` | PASS |
| [AUD-048](0.4.0.md#aud-048) | [0.4.0](0.4.0.md) | 2026-12-06 | `cdf87d0` | FAIL |
| [AUD-049](0.4.0.md#aud-049) | [0.4.0](0.4.0.md) | 2026-12-06 | `9cd061c` | FAIL |
| [AUD-050](0.4.0.md#aud-050) | [0.4.0](0.4.0.md) | 2026-12-06 | `0bfe11c` | FAIL |
| [AUD-051](0.4.0.md#aud-051) | [0.4.0](0.4.0.md) | 2026-12-06 | `4429e40` | FAIL |
| [AUD-052](0.4.0.md#aud-052) | [0.4.0](0.4.0.md) | 2026-12-06 | `e3e4b5d` | FAIL |
| [AUD-053](0.4.0.md#aud-053) | [0.4.0](0.4.0.md) | 2026-12-06 | `f762839` | INCOMPLETE |
| [AUD-054](0.4.0.md#aud-054) | [0.4.0](0.4.0.md) | 2026-12-06 | `b8a9113` | INCOMPLETE |
| [AUD-055](0.4.0.md#aud-055) | [0.4.0](0.4.0.md) | 2026-12-06 | `bb3cb50` | INCOMPLETE |
| [AUD-056](0.4.0.md#aud-056) | [0.4.0](0.4.0.md) | 2026-12-06 | `bb3cb50` | FAIL |
| [AUD-057](0.4.0.md#aud-057) | [0.4.0](0.4.0.md) | 2026-12-06 | `498c0a0` | FAIL |
| [AUD-058](0.4.0.md#aud-058) | [0.4.0](0.4.0.md) | 2026-12-06 | `f1e2c0f` | INCOMPLETE |

Each record's register gives finding IDs, fix commits and verification; the 0.1.0 and 0.2.0 records also list corrections to older reports. The [native CI run of 0.1.1](https://github.com/hobby-eng/secret-protection-core/actions/runs/43745920704) covered Linux x86-64, Linux ARM64, macOS and Windows. The [native CI run of 0.2.0](https://github.com/hobby-eng/secret-protection-core/actions/runs/45691047894) covered them at `ccec213`, after the fixes of what the first native runs found: [Native verification of 0.2.0](0.2.0.md#native-verification-of-020).
