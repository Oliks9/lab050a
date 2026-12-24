#!/usr/bin/python3
"""Учебная модель унаследованной службы для задания 050-A.

Служба читает задания из inbox, создаёт результаты в outbox и обновляет
служебное состояние. Это модель для сравнения границ изоляции, а не
реальная унаследованная служба.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

VERSION_FALLBACK = "0.0-unknown"
STOP = False

ROOT: Path
INBOX: Path
WORK: Path
OUTBOX: Path
STATE_DIR: Path
QUARANTINE: Path
TMP: Path
RESOURCE: Path
CONTROL: Path
PROTECTED_SECRET: Path
HOST_MARKER = Path("/tmp/lab050a-host-marker")
STATE_FILE: Path
PROFILE = "unknown"
VERSION = VERSION_FALLBACK


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(event: str, **fields) -> None:
    parts = [f"event={event}"]
    for key in sorted(fields):
        value = str(fields[key]).replace("\n", " ").replace("\r", " ")
        parts.append(f"{key}={value}")
    print(" ".join(parts), flush=True)


def on_stop(signum, _frame) -> None:
    global STOP
    STOP = True
    log("signal_received", signal=signum)


def atomic_write_json(path: Path, data: dict, mode: int = 0o640) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_version() -> str:
    try:
        value = Path(__file__).with_name("VERSION").read_text(encoding="utf-8").strip()
        return value or VERSION_FALLBACK
    except OSError:
        return VERSION_FALLBACK


def inode_of_ns(kind: str) -> str:
    try:
        return os.readlink(f"/proc/self/ns/{kind}")
    except OSError:
        return "unknown"


def self_cgroup() -> str:
    try:
        return Path("/proc/self/cgroup").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def load_state() -> dict:
    default = {
        "starts": 0,
        "jobs_total": 0,
        "jobs_ok": 0,
        "jobs_failed": 0,
    }
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
            else:
                log("state_invalid", reason="not_an_object")
        except Exception as exc:  # noqa: BLE001 - state must not stop the service
            log("state_read_error", error=f"{type(exc).__name__}: {exc}")
    return default


def save_state(state: dict) -> None:
    state["profile"] = PROFILE
    state["version"] = VERSION
    state["pid"] = os.getpid()
    state["updated_at"] = now_iso()
    atomic_write_json(STATE_FILE, state)


def file_meta(path: Path) -> dict:
    """Return accessibility metadata without exposing file contents."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(4096)
        return {
            "accessible": True,
            "size": path.stat().st_size,
            "sha256_16": hashlib.sha256(data).hexdigest()[:16],
        }
    except OSError as exc:
        return {
            "accessible": False,
            "errno": exc.errno,
            "error": exc.strerror,
        }


def access_probe(job_id: str) -> dict:
    result = {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "groups": os.getgroups(),
        "mount_ns": inode_of_ns("mnt"),
        "pid_ns": inode_of_ns("pid"),
        "cgroup": self_cgroup(),
        "env": {
            "HOME": os.environ.get("HOME"),
            "TMPDIR": os.environ.get("TMPDIR"),
            "LAB050A_PROFILE": os.environ.get("LAB050A_PROFILE"),
        },
        "own_resource": file_meta(RESOURCE),
        "control_resource": file_meta(CONTROL / "resource.txt"),
        "control_heartbeat": file_meta(CONTROL / "heartbeat.json"),
        "protected_root_secret": file_meta(PROTECTED_SECRET),
        "host_tmp_marker": file_meta(HOST_MARKER),
    }

    try:
        names = sorted(p.name for p in CONTROL.iterdir())
        result["control_dir_list"] = {
            "accessible": True,
            "entries": len(names),
        }
    except OSError as exc:
        result["control_dir_list"] = {
            "accessible": False,
            "errno": exc.errno,
            "error": exc.strerror,
        }

    probe = CONTROL / f"legacy-write-probe-{job_id}.txt"
    try:
        with open(probe, "x", encoding="utf-8") as fh:
            fh.write("LEGACY_WRITE_PROBE\n")
        result["control_dir_write"] = {
            "succeeded": True,
            "path": str(probe),
        }
    except OSError as exc:
        result["control_dir_write"] = {
            "succeeded": False,
            "errno": exc.errno,
            "error": exc.strerror,
        }
    return result


def cpu_job(param) -> dict:
    try:
        seconds = float(param)
    except (TypeError, ValueError) as exc:
        raise ValueError("cpu requires numeric CPU seconds") from exc
    if not 0.1 <= seconds <= 30.0:
        raise ValueError("cpu seconds must be in [0.1, 30]")

    start_cpu = time.process_time()
    start_wall = time.monotonic()
    value = 0
    while time.process_time() - start_cpu < seconds and not STOP:
        for _ in range(50000):
            value = (value * 1103515245 + 12345) & 0x7FFFFFFF
    used_cpu = time.process_time() - start_cpu
    wall = time.monotonic() - start_wall
    return {
        "requested_cpu_seconds": seconds,
        "used_cpu_seconds": round(used_cpu, 3),
        "wall_seconds": round(wall, 3),
        "cpu_to_wall": round(used_cpu / wall, 3) if wall > 0 else None,
        "value": value,
    }


def rss_kb() -> int | None:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def memory_job(param) -> dict:
    try:
        mb = int(param)
    except (TypeError, ValueError) as exc:
        raise ValueError("memory requires integer megabytes") from exc
    if not 1 <= mb <= 512:
        raise ValueError("memory MB must be in [1, 512]")

    buffer = bytearray(mb * 1024 * 1024)
    for offset in range(0, len(buffer), 4096):
        buffer[offset] = 1
    time.sleep(1.0)
    result = {
        "requested_mb": mb,
        "allocated": True,
        "rss_kb": rss_kb(),
    }
    del buffer
    return result


def make_result(
    job_id: str,
    job_type: str,
    status: str,
    started_at: str,
    details: dict | None = None,
    error: str | None = None,
    submitted_by: str | None = None,
) -> dict:
    return {
        "job_id": job_id,
        "type": job_type,
        "status": status,
        "profile": PROFILE,
        "version": VERSION,
        "uid": os.getuid(),
        "gid": os.getgid(),
        "groups": os.getgroups(),
        "submitted_by": submitted_by,
        "started_at": started_at,
        "finished_at": now_iso(),
        "details": details or {},
        "error": error,
    }


def write_result(result: dict) -> None:
    path = OUTBOX / f"{result['job_id']}.result.json"
    atomic_write_json(path, result)
    log(
        "result_written",
        job_id=result["job_id"],
        job_type=result["type"],
        status=result["status"],
        path=path,
    )


def quarantine_job(path: Path) -> None:
    target = QUARANTINE / path.name
    try:
        os.replace(path, target)
    except OSError as exc:
        log("quarantine_error", path=path, error=f"{type(exc).__name__}: {exc}")


def recover_stale() -> int:
    count = 0
    for path in sorted(WORK.glob("*.job.json")):
        job_id = path.name[: -len(".job.json")]
        job_type = "unknown"
        try:
            payload = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(payload, dict):
                job_type = str(payload.get("type", "unknown"))
        except Exception:  # noqa: BLE001 - a stale malformed job is still evidence
            pass
        result_path = OUTBOX / f"{job_id}.result.json"
        if not result_path.exists():
            result = make_result(
                job_id,
                job_type,
                "error",
                now_iso(),
                error="job_interrupted_by_service_restart_or_kill",
            )
            try:
                write_result(result)
            except OSError as exc:
                log(
                    "stale_result_error",
                    job_id=job_id,
                    error=f"{type(exc).__name__}: {exc}",
                )
        quarantine_job(path)
        log("stale_recovered", job_id=job_id, job_type=job_type)
        count += 1
    return count


def process_job(path: Path, state: dict) -> None:
    job_id = path.name[: -len(".job.json")]
    started_at = now_iso()
    log("job_start", job_id=job_id)

    job_type = "unknown"
    submitted_by = None
    status = "error"
    details: dict = {}
    error = None
    keep_source = False

    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(payload, dict):
            raise ValueError("job payload must be a JSON object")
        job_type = str(payload.get("type", "unknown"))
        submitted_by = payload.get("submitted_by")
        param = payload.get("param")

        if job_type == "echo":
            message = "" if param is None else str(param)
            if len(message) > 4096:
                raise ValueError("echo message is too long")
            details = {"message": message}
            status = "ok"
        elif job_type == "version":
            details = {"version": VERSION, "profile": PROFILE, "schema": 4}
            status = "ok"
        elif job_type == "access":
            details = access_probe(job_id)
            status = "ok"
        elif job_type == "cpu":
            details = cpu_job(param)
            status = "ok"
        elif job_type == "memory":
            details = memory_job(param)
            status = "ok"
        elif job_type == "crash":
            log("crash_injected", job_id=job_id, signal="SIGABRT")
            state["phase"] = "crash_injected"
            state["last_job"] = job_id
            state["last_crash_request"] = now_iso()
            save_state(state)
            time.sleep(0.1)
            os.kill(os.getpid(), signal.SIGABRT)
            raise RuntimeError("SIGABRT did not terminate the service")
        else:
            raise ValueError(f"unsupported job type: {job_type}")
    except Exception as exc:  # noqa: BLE001 - a bad job must not stop the worker
        error = f"{type(exc).__name__}: {exc}"
        status = "error"
        keep_source = True
        log("job_error", job_id=job_id, job_type=job_type, error=error)

    result = make_result(
        job_id,
        job_type,
        status,
        started_at,
        details=details,
        error=error,
        submitted_by=submitted_by,
    )
    try:
        write_result(result)
    except OSError as exc:
        log(
            "result_write_error",
            job_id=job_id,
            error=f"{type(exc).__name__}: {exc}",
        )
        keep_source = True

    if keep_source:
        quarantine_job(path)
    else:
        try:
            path.unlink()
        except OSError as exc:
            log("work_cleanup_error", job_id=job_id, error=str(exc))

    state["jobs_total"] = int(state.get("jobs_total", 0)) + 1
    if status == "ok":
        state["jobs_ok"] = int(state.get("jobs_ok", 0)) + 1
    else:
        state["jobs_failed"] = int(state.get("jobs_failed", 0)) + 1
    state["last_job"] = job_id
    state["last_status"] = status
    state["phase"] = "running"
    try:
        save_state(state)
    except OSError as exc:
        log("state_write_error", error=f"{type(exc).__name__}: {exc}")
    log("job_done", job_id=job_id, job_type=job_type, status=status)


def process_pending(state: dict) -> int:
    processed = 0
    for path in sorted(INBOX.glob("*.job.json")):
        work_path = WORK / path.name
        try:
            os.replace(path, work_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            log("claim_error", path=path, error=f"{type(exc).__name__}: {exc}")
            continue
        process_job(work_path, state)
        processed += 1
    return processed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab 050-A legacy job worker model")
    parser.add_argument("--root", default="/srv/lab050a", help="model data root")
    parser.add_argument(
        "--once",
        action="store_true",
        help="process the current queue once and exit (for diagnostics)",
    )
    return parser.parse_args(argv)


def setup_paths(root_value: str) -> None:
    global ROOT, INBOX, WORK, OUTBOX, STATE_DIR, QUARANTINE, TMP
    global RESOURCE, CONTROL, PROTECTED_SECRET, STATE_FILE

    ROOT = Path(root_value)
    INBOX = ROOT / "inbox"
    WORK = ROOT / "work"
    OUTBOX = ROOT / "outbox"
    STATE_DIR = ROOT / "state"
    QUARANTINE = ROOT / "quarantine"
    TMP = ROOT / "tmp"
    RESOURCE = ROOT / "resource" / "legacy-input.txt"
    CONTROL = ROOT / "control"
    PROTECTED_SECRET = ROOT / "protected" / "root-secret.txt"
    STATE_FILE = STATE_DIR / "service_state.json"


def main(argv: list[str] | None = None) -> int:
    global PROFILE, VERSION

    args = parse_args(sys.argv[1:] if argv is None else argv)
    setup_paths(args.root)
    PROFILE = os.environ.get("LAB050A_PROFILE", "unknown")
    VERSION = read_version()

    for directory in (INBOX, WORK, OUTBOX, STATE_DIR, QUARANTINE, TMP):
        if not directory.is_dir():
            print(f"missing required directory: {directory}", file=sys.stderr)
            return 2

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)

    state = load_state()
    state["starts"] = int(state.get("starts", 0)) + 1
    state["last_start"] = now_iso()
    state["phase"] = "starting"
    state["stale_recovered_last"] = recover_stale()

    startup = {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "groups": os.getgroups(),
        "profile": PROFILE,
        "version": VERSION,
        "starts": state["starts"],
        "stale_recovered": state["stale_recovered_last"],
        "mount_ns": inode_of_ns("mnt"),
        "pid_ns": inode_of_ns("pid"),
        "cgroup": self_cgroup(),
        "own_resource": file_meta(RESOURCE),
    }
    state["phase"] = "running"
    save_state(state)
    log("startup", **startup)

    if args.once:
        process_pending(state)
        state["phase"] = "stopped"
        state["last_stop"] = now_iso()
        save_state(state)
        log("stop", reason="once")
        return 0

    log("loop_ready", poll_seconds=0.2)
    while not STOP:
        try:
            process_pending(state)
        except Exception as exc:  # noqa: BLE001 - keep the model observable
            log("loop_error", error=f"{type(exc).__name__}: {exc}")
        time.sleep(0.2)

    state["phase"] = "stopped"
    state["last_stop"] = now_iso()
    try:
        save_state(state)
    except OSError as exc:
        log("state_write_error", error=f"{type(exc).__name__}: {exc}")
    log("stop", reason="signal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
