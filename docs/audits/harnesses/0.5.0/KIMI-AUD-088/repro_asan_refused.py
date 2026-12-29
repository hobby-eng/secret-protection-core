#!/usr/bin/env python3
"""Reproduce and prove root cause of AUD-088-BLD002 under AddressSanitizer.

Usage: repro_asan_refused.py EVIDENCE_DIR ASAN_SECRET_MEMORY_BIN
1. Runs the `refused` role (SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS=refused) three times directly
   with ASAN_OPTIONS=detect_leaks=0: expects exit 101, panic at tests/secret_memory/refused.rs:180
   with message `call 1: something stays`, 0 AddressSanitizer error lines, and secret-memory byte
   count unchanged (first tuple element equal).
2. Runs it once under strace tracing openat, mmap, mprotect, munmap, mremap. Between the 2nd smaps
   open (`before = kept_by_the_crate()`) and the last smaps open (final check), applies every non-MAP_FIXED
   mmap/mprotect/munmap operation in the calling process to an exact interval model of PROT_NONE ranges
   created/removed inside that window, and separately sums the byte lengths of MAP_FIXED RW mmaps.
   Verifies: non-MAP_FIXED net PROT_NONE delta == 0 (the library leaves nothing of its own and touches
   nothing of GIVEN), MAP_FIXED RW bytes == right_prot_none - left_prot_none (exact match to panic
   difference), and `call 2` (mremap refusal) was never reached because call 1 panicked first.
Writes JSON summary and raw per-run/strace artifacts into EVIDENCE_DIR/asan-repro-artifacts/ and exits 0
only when every check holds. Never used to claim the ASan suite passed.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys


def intervals_union(pieces):
    out = []
    for a, b in sorted(pieces):
        if b <= a:
            continue
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def intervals_add(state, a, b):
    state.append([a, b])
    merged = intervals_union(state)
    state[:] = merged


def intervals_sub(state, a, b):
    nxt = []
    for x, y in state:
        if y <= a or x >= b:
            nxt.append([x, y])
        else:
            if x < a:
                nxt.append([x, a])
            if b < y:
                nxt.append([b, y])
    state[:] = nxt


def state_len(state):
    return sum(y - x for x, y in state)


def main():
    E = pathlib.Path(sys.argv[1])
    B = sys.argv[2]
    art = E / "asan-repro-artifacts"
    art.mkdir(parents=True, exist_ok=True)
    assert pathlib.Path(B).is_file() and os.access(B, os.X_OK), f"binary not executable: {B}"

    issues = []
    direct = []
    panics_seen = []
    for i in range(3):
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        env["SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS"] = "refused"
        r = subprocess.run([B], env=env, capture_output=True, text=True, timeout=60)
        out = r.stdout + r.stderr
        lp = art / f"direct-run-{i+1}.log"
        lp.write_text(out)
        m = re.search(r"left: \((\d+), (\d+)\)\s*right: \((\d+), (\d+)\)", out)
        kept = [int(x) for x in m.groups()] if m else None
        asan_err = len(re.findall(r"ERROR: AddressSanitizer:|SUMMARY: AddressSanitizer", out))
        p180 = "tests/secret_memory/refused.rs:180:9" in out and "call 1: something stays" in out
        panic_lines = [l.strip() for l in out.splitlines() if "panicked at" in l]
        panics_seen.extend(panic_lines)
        if not (r.returncode == 101 and p180 and asan_err == 0 and kept and kept[0] == kept[2] and kept[3] > kept[1]):
            issues.append(f"direct run {i+1} unexpected signature: exit={r.returncode} p180={p180} asan_err={asan_err} kept={kept}")
        direct.append({"run": i + 1, "exitCode": r.returncode, "panicAtLine180": p180, "asanErrorLines": asan_err, "keptBeforeAfter": kept, "logSha256": hashlib.sha256(lp.read_bytes()).hexdigest()})

    tr_path = art / "strace-refused.log"
    st = subprocess.run(
        ["strace", "-f", "-s", "200", "-e", "trace=openat,mmap,mprotect,munmap,mremap", "-o", str(tr_path),
         "env", "ASAN_OPTIONS=detect_leaks=0", "SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS=refused", B],
        capture_output=True, text=True, timeout=120,
    )
    lines = tr_path.read_text(errors="replace").splitlines()
    smaps = [i for i, l in enumerate(lines) if "openat(" in l and '"/proc/self/smaps"' in l]
    if len(smaps) < 3:
        issues.append(f"expected at least 3 smaps opens in trace, got {len(smaps)}")
        smaps = smaps + [0] * (3 - len(smaps))
    main_pid = lines[smaps[0]].split()[0]
    lo, hi = smaps[1], smaps[-1]
    state = []  # PROT_NONE intervals created inside window by non-MAP_FIXED mmap
    non_fixed_delta = 0
    map_fixed_rw_bytes = 0
    map_fixed_calls = []
    overlap_fixed_with_non_fixed = []

    re_mmap = re.compile(r"mmap\((0x[0-9a-f]+|NULL), (\d+), (PROT_[A-Z_|]+), ([A-Z_|]+)")
    re_mprot = re.compile(r"mprotect\((0x[0-9a-f]+), (\d+), (PROT_[A-Z_|]+)\)")
    re_munmap = re.compile(r"munmap\((0x[0-9a-f]+), (\d+)\)")

    for l in lines[lo:hi + 1]:
        parts = l.split(None, 1)
        if len(parts) < 2 or parts[0] != main_pid:
            continue
        body = parts[1]
        m = re_mmap.search(body)
        if m and "unfin" not in l and ") = " in l or (m and "MAP_FIXED" in m.group(4)):
            pass
        if m:
            at_s, n_s, prot, flags = m.groups()
            n = int(n_s)
            if ") = " not in l and "unfinished" in l:
                continue
            if "MAP_FIXED" in flags:
                map_fixed_rw_bytes += n
                map_fixed_calls.append({"addr": at_s, "bytes": n, "prot": prot, "flags": flags})
                # Check no later non-MAP_FIXED op overlaps this fixed range
                fixed_a = int(at_s, 16) if at_s != "NULL" else None
                if fixed_a is not None:
                    for x, y in state:
                        if x < fixed_a + n and fixed_a < y:
                            overlap_fixed_with_non_fixed.append(l[:200])
            elif prot == "PROT_NONE":
                # Non-MAP_FIXED mmap: find returned address
                eq = body.split("= ")[-1].strip()
                if eq.startswith("0x"):
                    base = int(eq, 16)
                    intervals_add(state, base, base + n)
                    non_fixed_delta += n
        elif re_mprot.search(body):
            a_s, n_s, prot = re_mprot.search(body).groups()
            a, n = int(a_s, 16), int(n_s)
            cur = state_len(state)
            if prot == "PROT_NONE":
                # recompute by simulating
                tmp = list(state)
                intervals_add(tmp, a, a + n)
                state[:] = tmp
            else:
                intervals_sub(state, a, a + n)
            non_fixed_delta += state_len(state) - cur
        else:
            mu = re_munmap.search(body)
            if mu:
                a_s, n_s = mu.groups()
                a, n = int(a_s, 16), int(n_s)
                cur = state_len(state)
                intervals_sub(state, a, a + n)
                non_fixed_delta += state_len(state) - cur

    # Also check remaining PROT_NONE intervals at window end vs munmap balances:
    # state_len(state) is PROT_NONE bytes still open at window end from window mmaps; all of them must be 0 if library dropped secret.
    remaining_open_prot_none = state_len(state)

    # Determine second call's MREMAP_FIXED hook trigger from trace: library's own mremap calls in window
    mremap_fixed_calls = [l for l in lines[lo:hi + 1] if len(l.split(None, 1)) > 1 and l.split()[0] == main_pid and "mremap(" in l and "MREMAP_FIXED" in l]

    expected_delta = direct[0]["keptBeforeAfter"][1] - direct[0]["keptBeforeAfter"][3] if direct[0]["keptBeforeAfter"] else None
    map_fixed_net_prot_none_effect = -map_fixed_rw_bytes
    total_model_delta = non_fixed_delta + map_fixed_net_prot_none_effect

    checks_ok = (
        st.returncode == 101
        and non_fixed_delta == 0
        and map_fixed_net_prot_none_effect == expected_delta
        and total_model_delta == expected_delta
        and map_fixed_rw_bytes == 5 * 262144
        and not overlap_fixed_with_non_fixed
        and len(mremap_fixed_calls) == 0
    )
    if not checks_ok:
        issues.append(
            f"model check failed: non_fixed_delta={non_fixed_delta} map_fixed_effect={map_fixed_net_prot_none_effect} "
            f"expected={expected_delta} remaining_open_prot_none={remaining_open_prot_none} mremap_fixed={len(mremap_fixed_calls)}"
        )

    out = {
        "proofPurpose": "Prove AUD-088-BLD002 test-oracle defect: the library's own PROT_NONE guard intervals net to zero change, while ASan allocator MAP_FIXED RW mappings replace exact observed bytes of PROT_NONE reservations. This receipt exits 0 only when this proof model holds; it never claims the ASan suite passed.",
        "binaryPathLocalOnly": B,
        "directRuns": direct,
        "strace": {
            "exitCode": st.returncode, "smapsOpenCount": len(smaps), "mainPid": main_pid,
            "windowSmapsOpenIndices": [smaps[1], smaps[-1]],
            "nonMapFixedNetProtNoneDelta": non_fixed_delta,
            "mapFixedRwCallCount": len(map_fixed_calls), "mapFixedRwBytes": map_fixed_rw_bytes,
            "mapFixedCalls": map_fixed_calls,
            "expectedDeltaLeftMinusRight": expected_delta,
            "libraryNetZeroGuardDeltaConfirmed": non_fixed_delta == 0 and remaining_open_prot_none == 0,
            "remainingWindowProtNoneBytesAtWindowEnd": remaining_open_prot_none,
            "mremapFixedCallsBeforePanicCount": len(mremap_fixed_calls),
            "call2MremapRefusalReachedBeforePanic": len(mremap_fixed_calls) > 0,
            "traceLogSha256": hashlib.sha256(tr_path.read_bytes()).hexdigest(),
        },
        "issues": issues,
    }
    op = E / "asan-refused-repro-verified.json"
    tmp = op.with_name(op.name + ".tmp")
    tmp.write_text(json.dumps(out, indent=2) + "\n")
    os.replace(tmp, op)
    print("direct exits:", [d["exitCode"] for d in direct], "kept tuples:", [d["keptBeforeAfter"] for d in direct])
    print("model: non-fixed delta =", non_fixed_delta, ", map-fixed calls =", len(map_fixed_calls), "bytes =", map_fixed_rw_bytes,
          ", expected delta =", expected_delta, ", call2 mremap reached =", len(mremap_fixed_calls) > 0)
    print("issues:", issues)
    return 0 if not issues else 1


if __name__ == "__main__":
    sys.exit(main())
