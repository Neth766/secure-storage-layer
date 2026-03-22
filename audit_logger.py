"""Structured audit logging helpers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def log_event(
    log_path: str | Path,
    *,
    actor: str,
    action: str,
    outcome: str,
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    target = Path(log_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "outcome": outcome,
        "source_ip": source_ip or "unknown",
        "details": details or {},
    }

    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=True) + "\n")

    return entry


def read_recent_events(log_path: str | Path, *, limit: int = 20) -> list[dict[str, Any]]:
    target = Path(log_path)
    if not target.exists():
        return []

    with target.open("r", encoding="utf-8") as handle:
        lines = handle.readlines()

    events: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events
