"""Append-only local audit log (``~/.agentguard/audit.jsonl``).

Every decision and every spend entry lands here so a team lead can answer "what did the
agent try at 03:12, and which rule stopped it" without any cloud account. Records keep a
masked excerpt and a SHA-256 of the payload, never the raw secret.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .policy import default_home

SCHEMA_VERSION = 1
MAX_BYTES = 8 * 1024 * 1024


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def today_local() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d")


def payload_hash(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:32]


@dataclass
class AuditLedger:
    path: Optional[Path] = None
    home: Optional[Path] = None
    max_bytes: int = MAX_BYTES

    def __post_init__(self) -> None:
        if self.path is None:
            base = Path(self.home) if self.home else default_home()
            self.path = base / "audit.jsonl"
        else:
            self.path = Path(self.path)
        if self.home is None:
            self.home = self.path.parent

    # -- writing ------------------------------------------------------
    def append(self, event: str, **fields: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {"ts": now_iso(), "v": SCHEMA_VERSION, "event": event}
        entry.update({key: value for key, value in fields.items() if value is not None})
        self._rotate_if_needed()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        try:
            if self.path.stat().st_size == len(line) + 1:  # newly created file
                self.path.chmod(0o600)
            self.path.parent.chmod(0o700)
        except OSError:  # pragma: no cover - non-POSIX filesystems
            pass
        return entry

    def _rotate_if_needed(self) -> None:
        if not self.path.exists():
            return
        if self.path.stat().st_size < self.max_bytes:
            return
        rotated = self.path.with_suffix(self.path.suffix + ".1")
        try:
            if rotated.exists():
                rotated.unlink()
            os.replace(self.path, rotated)
        except OSError:  # pragma: no cover - best effort
            pass

    # -- reading ------------------------------------------------------
    def entries(self, limit: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        if not self.path.exists():
            return iter(())
        collected: List[Dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    collected.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        if limit is not None:
            collected = collected[-limit:]
        return iter(collected)

    def tail(self, count: int = 20) -> List[Dict[str, Any]]:
        return list(self.entries(limit=count))

    def spend_entries(self) -> Iterator[Dict[str, Any]]:
        return (entry for entry in self.entries() if entry.get("event") == "spend")

    def total_cost(self, day: Optional[str] = None, session_id: Optional[str] = None) -> float:
        total = 0.0
        for entry in self.spend_entries():
            if day and not str(entry.get("ts", "")).startswith(day):
                continue
            if session_id and entry.get("session") != session_id:
                continue
            total += float(entry.get("cost_usd") or 0.0)
        return round(total, 6)

    def count(self, event: Optional[str] = None, day: Optional[str] = None) -> int:
        total = 0
        for entry in self.entries():
            if event and entry.get("event") != event:
                continue
            if day and not str(entry.get("ts", "")).startswith(day):
                continue
            total += 1
        return total
