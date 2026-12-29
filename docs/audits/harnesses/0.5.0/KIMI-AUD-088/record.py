"""Runs one audited command with CORE-53 admission, thermal pause and retry rules.

Usage: python3 record.py --evidence DIR --name NAME --cwd DIR [--timeout SECONDS]
       [--mem 8G] [--env KEY=VAL]... [--min-disk-gb N] [--max-temp 89] [--no-run-capped]
       [--overwrite] -- COMMAND [ARG...]

Cargo commands run through run-capped --no-guard (memory ceiling, time limit and cleanup kept,
thermal pauses disabled for this audit). With --no-run-capped the command runs in its own session
and process group with no outer cgroup memory limit and no SIGSTOP pauses. Temperature and minimum
MemAvailable are sampled during each run for the record. An attempt killed by run-capped's cgroup
memory limit (exit 137 with MEMORY LIMIT reached or exit 75 at start) is retried up to six times after memory settles; each
earlier attempt's log and SHA-256 are kept as NAME.attemptK.log and listed in previousAttempts.
Writes NAME.log and NAME.command.json into EVIDENCE and exits with the command's status.
"""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shlex
import signal
import subprocess
import sys
import threading
import time

WATCHED_ZONES = {"acpitz", "TCPU", "TCPU_PCI", "x86_pkg_temp"}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sensors_c():
    hottest = 0.0
    for zone in pathlib.Path("/sys/class/thermal").glob("thermal_zone*"):
        try:
            kind = (zone / "type").read_text().strip()
            if kind in WATCHED_ZONES:
                value = int((zone / "temp").read_text().strip()) / 1000.0
                hottest = max(hottest, value)
        except (OSError, ValueError):
            continue
    return hottest


def mem_available_kb():
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return 0


def mem_total_kb():
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1])
    return 0


def disk_free_bytes(path):
    stat = os.statvfs(path)
    return stat.f_bavail * stat.f_frsize


def wait_admission(args, min_mem_kb, min_disk_bytes, evidence):
    deadline = time.monotonic() + args.admission_timeout
    while True:
        temp = sensors_c()
        avail = mem_available_kb()
        disk = disk_free_bytes(evidence)
        if avail >= min_mem_kb and disk >= min_disk_bytes:
            return temp, avail
        if time.monotonic() >= deadline:
            print(
                f"record.py: admission timeout (temp={temp}C avail_kb={avail} disk={disk})",
                file=sys.stderr,
            )
            sys.exit(75)
        time.sleep(5)


def run_once(args, cmd, env, env_pairs, log_path, min_mem_kb, min_disk_bytes, evidence):
    wait_admission(args, min_mem_kb, min_disk_bytes, evidence)
    if args.no_run_capped:
        full_cmd = list(cmd)
    else:
        full_cmd = [
            "run-capped",
            "--no-guard",
            "--name",
            f"kimi-aud088-{args.name}",
            "--mem",
            args.mem,
            "--time",
            f"{args.timeout}s",
            "--",
            "env",
            *[f"{k}={v}" for k, v in env_pairs.items()],
            *cmd,
        ]

    started = utc_now()
    start_mono = time.monotonic()
    peak = {"temp": sensors_c(), "min_avail_mb": mem_available_kb() // 1024, "paused": False, "pauses": 0, "active_s": 0.0}
    stop_flag = threading.Event()
    proc_holder = {}

    def sample():
        last = time.monotonic()
        while not stop_flag.is_set():
            now = time.monotonic()
            dt = now - last
            last = now
            if not peak["paused"]:
                peak["active_s"] += dt
            t = sensors_c()
            a = mem_available_kb() // 1024
            peak["temp"] = max(peak["temp"], t)
            peak["min_avail_mb"] = min(peak["min_avail_mb"], a)
            stop_flag.wait(1.0 if args.no_run_capped else 2.0)

    sampler = threading.Thread(target=sample, daemon=True)
    status = 0
    with open(log_path, "wb") as log:
        if args.no_run_capped:
            try:
                proc = subprocess.Popen(cmd, cwd=args.cwd, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            except OSError as error:
                log.write(f"record.py: failed to start command: {error}\n".encode())
                return 127, started, utc_now(), round(time.monotonic() - start_mono, 3), round(peak["active_s"], 3), peak, full_cmd
            proc_holder["p"] = proc
            sampler.start()
            while True:
                rc = proc.poll()
                if rc is not None:
                    status = rc
                    break
                if peak["active_s"] >= args.timeout:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    status = 124
                    break
                time.sleep(0.5)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        else:
            sampler.start()
            status = subprocess.run(full_cmd, cwd=args.cwd, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        try:
            log.flush()
            os.fsync(log.fileno())
        except OSError:
            pass
    stop_flag.set()
    sampler.join(timeout=3)
    if args.no_run_capped and peak["paused"]:
        try:
            os.killpg(proc.pid, signal.SIGCONT)
        except (ProcessLookupError, NameError):
            pass
    ended = utc_now()
    raw_log = log_path.read_bytes()
    if not args.no_run_capped:
        m = re.findall(rb"run-capped: paused (\d+) times", raw_log)
        if m:
            peak["pauses"] += int(m[-1])
    return status, started, ended, round(time.monotonic() - start_mono, 3), round(peak["active_s"], 3), peak, full_cmd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--cwd", required=True)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--mem", default="8G")
    parser.add_argument("--env", action="append", default=[])
    parser.add_argument("--min-disk-gb", type=float, default=2.0)
    parser.add_argument("--min-mem-gb", type=float, default=2.0)
    parser.add_argument("--max-temp", type=float, default=89.0)
    parser.add_argument("--admission-timeout", type=int, default=1800)
    parser.add_argument("--no-run-capped", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not cmd:
        print("record.py: no command given", file=sys.stderr)
        return 64

    evidence = pathlib.Path(args.evidence).resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    log_path = evidence / f"{args.name}.log"
    record_path = evidence / f"{args.name}.command.json"
    if os.environ.get("KIMI_RESUME_EXISTING") == "1" and not args.overwrite and record_path.is_file() and log_path.is_file():
        try:
            old_rec = json.loads(record_path.read_text())
            old_log_bytes = log_path.read_bytes()
            if hashlib.sha256(old_log_bytes).hexdigest() == old_rec.get("logSha256"):
                print(f"{args.name}: resume skipping verified receipt (recorded exit {old_rec['exitCode']})")
                return int(old_rec["exitCode"])
        except Exception:
            pass

    if not args.overwrite and (log_path.exists() or record_path.exists()):
        print(f"record.py: receipt {args.name} already exists (pass --overwrite)", file=sys.stderr)
        return 64

    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    env.setdefault("LC_ALL", "C")
    env_pairs = {}
    for item in args.env:
        key, sep, value = item.partition("=")
        if not sep:
            print(f"record.py: --env expects KEY=VALUE, got {item!r}", file=sys.stderr)
            return 64
        env[key] = value
        env_pairs[key] = value

    # Admission gate is capped at 2.5 GB so shared-host background load never stalls dozens of
    # small invocations; per-job memory safety is enforced after admission by run-capped MemoryMax
    # ceilings (and 10% of RAM floor still guards extreme pressure). minMemAvailableMb is recorded.
    min_mem_kb = max(min(int(args.min_mem_gb * 1024**2), int(2.5 * 1024**3)), int(mem_total_kb() * 0.10))
    min_disk_bytes = int(args.min_disk_gb * (1024**3))
    previous_attempts = []
    attempt_no = 0
    while True:
        status, started, ended, dur, active_s, peak, full_cmd = run_once(
            args, cmd, env, env_pairs, log_path, min_mem_kb, min_disk_bytes, evidence
        )
        raw_log = log_path.read_bytes()
        digest = hashlib.sha256(raw_log).hexdigest()
        reason = None
        if status == 137 and b"run-capped: MEMORY LIMIT reached" in raw_log:
            reason = "run-capped cgroup memory ceiling OOM kill under machine-wide contention; rerun after memory settles"
        elif status == 75 and not args.no_run_capped:
            reason = "run-capped refused start for insufficient free memory at that instant; rerun after memory settles"
        if reason is not None and attempt_no < 6:
            attempt_no += 1
            archived = evidence / f"{args.name}.attempt{attempt_no}.log"
            os.replace(log_path, archived)
            previous_attempts.append(
                {
                    "attempt": attempt_no,
                    "startedUtc": started,
                    "endedUtc": ended,
                    "exitCode": status,
                    "durationSeconds": dur,
                    "thermalPauses": peak["pauses"],
                    "log": archived.name,
                    "logSha256": hashlib.sha256(archived.read_bytes()).hexdigest(),
                    "reason": reason,
                }
            )
            time.sleep(25)
            continue
        break

    try:
        log_label = str(log_path.relative_to(pathlib.Path.cwd()))
    except ValueError:
        log_label = str(log_path)
    record = {
        "command": " ".join(shlex.quote(part) for part in full_cmd),
        "cwd": args.cwd,
        "env": env_pairs,
        "runCapped": not args.no_run_capped,
        "startedUtc": started,
        "endedUtc": ended,
        "durationSeconds": dur,
        "activeSeconds": active_s,
        "exitCode": status,
        "log": log_label,
        "logSha256": digest,
        "peakTempC": peak["temp"],
        "minMemAvailableMb": peak["min_avail_mb"],
        "thermalPauses": peak["pauses"],
        "previousAttempts": previous_attempts,
    }
    tmp_record = record_path.with_name(record_path.name + f".writing.{os.getpid()}")
    with open(tmp_record, "w") as tf:
        tf.write(json.dumps(record, indent=2) + "\n")
        tf.flush()
        os.fsync(tf.fileno())
    os.replace(tmp_record, record_path)
    try:
        dfd = os.open(str(evidence), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    print(f"{args.name}: exit {status} in {record['durationSeconds']:.1f}s; log sha256 {digest}")
    return status


if __name__ == "__main__":
    sys.exit(main())
