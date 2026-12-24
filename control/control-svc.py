#!/usr/bin/python3
"""Контрольная служба для задания 050-A.

Она независимо читает собственный ресурс и публикует heartbeat. По этой
последовательности измеряется, сохраняет ли соседняя функция доступ к
своему ресурсу при отказе унаследованной службы.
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

STOP = False
ROOT: Path
RESOURCE: Path
HEARTBEAT: Path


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


def read_resource() -> tuple[bool, int | None, str | None]:
    try:
        data = RESOURCE.read_bytes()
        return True, len(data), hashlib.sha256(data).hexdigest()
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab 050-A control resource probe")
    parser.add_argument("--root", default="/srv/lab050a/control", help="control directory")
    parser.add_argument("--interval", type=float, default=1.0, help="heartbeat interval, seconds")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global ROOT, RESOURCE, HEARTBEAT

    args = parse_args(sys.argv[1:] if argv is None else argv)
    ROOT = Path(args.root)
    RESOURCE = ROOT / "resource.txt"
    HEARTBEAT = ROOT / "heartbeat.json"

    if not ROOT.is_dir():
        print(f"missing control directory: {ROOT}", file=sys.stderr)
        return 2

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)

    reads = 0
    failures = 0
    log(
        "control_start",
        uid=os.getuid(),
        gid=os.getgid(),
        interval=args.interval,
        resource=str(RESOURCE),
    )

    while not STOP:
        ok, size, digest = read_resource()
        if ok:
            reads += 1
        else:
            failures += 1
            log("resource_read_error", error=digest)
            digest = None

        heartbeat = {
            "service": "control050",
            "source": "lab050a-control",
            "timestamp": time.time(),
            "timestamp_iso": now_iso(),
            "pid": os.getpid(),
            "uid": os.getuid(),
            "gid": os.getgid(),
            "resource_reads": reads,
            "resource_read_failures": failures,
            "resource_ok": ok,
            "resource_size": size,
            "resource_sha256": digest,
        }
        try:
            atomic_write_json(HEARTBEAT, heartbeat)
        except OSError as exc:
            log("heartbeat_write_error", error=f"{type(exc).__name__}: {exc}")

        if reads % 10 == 0:
            log(
                "control_heartbeat",
                reads=reads,
                resource_ok=ok,
                resource_size=size,
            )

        # Sleep in small units so SIGTERM is handled promptly.
        deadline = time.monotonic() + max(0.1, args.interval)
        while not STOP and time.monotonic() < deadline:
            time.sleep(0.05)

    log("control_stop", reads=reads, failures=failures)
    return 0


if __name__ == "__main__":
    sys.exit(main())
