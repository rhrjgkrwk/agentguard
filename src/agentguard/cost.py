"""Token pricing and the spend circuit breaker.

The breaker is the part no local linter has: it prices each model call, adds it to the
session and calendar-day totals in the local ledger, and refuses the next call (exit 2)
once a budget is exhausted — so an agent in a retry loop cannot quietly bill thousands of
dollars overnight.
"""

from __future__ import annotations

import json
import math
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .ledger import AuditLedger, payload_hash, today_local
from .policy import default_home


def estimate_tokens(text: str) -> int:
    """Rough token count (~4 characters per token) for payloads with no usage field."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


@dataclass
class Pricing:
    models: Dict[str, Dict[str, float]] = field(default_factory=dict)
    default_rates: Dict[str, float] = field(default_factory=lambda: {"input": 3.0, "output": 15.0})

    @classmethod
    def from_data(cls, data: Optional[Dict[str, Any]] = None) -> "Pricing":
        data = data or {}
        models = {str(name).lower(): _clean_rates(rates) for name, rates in (data.get("models") or {}).items()}
        default = models.pop("default", None) or {"input": 3.0, "output": 15.0}
        return cls(models=models, default_rates=default)

    def resolve(self, model: str) -> Tuple[str, Dict[str, float]]:
        name = (model or "").strip().lower()
        for prefix in ("anthropic/", "openai/", "google/", "models/", "openrouter/"):
            if name.startswith(prefix):
                name = name[len(prefix) :]
        if name in self.models:
            return name, self.models[name]
        for candidate, rates in self.models.items():
            if name.startswith(candidate) or candidate in name:
                return candidate, rates
        return "default", self.default_rates

    def cost(
        self,
        model: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read: int = 0,
        cache_write: int = 0,
    ) -> float:
        _, rates = self.resolve(model)
        total = (
            input_tokens * rates.get("input", 0.0)
            + output_tokens * rates.get("output", 0.0)
            + cache_read * rates.get("cache_read", 0.0)
            + cache_write * rates.get("cache_write", 0.0)
        ) / 1_000_000
        return round(total, 6)


def _clean_rates(rates: Dict[str, Any]) -> Dict[str, float]:
    cleaned = {key: float(value) for key, value in rates.items() if isinstance(value, (int, float))}
    cleaned.setdefault("input", 0.0)
    cleaned.setdefault("output", 0.0)
    cleaned.setdefault("cache_read", 0.0)
    cleaned.setdefault("cache_write", 0.0)
    return cleaned


@dataclass
class ChargeResult:
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    session_total: float
    day_total: float
    session_limit: float
    daily_limit: float
    decision: str  # allow | warn | block
    exit_code: int
    message: str
    session_id: str
    limit_hit: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model": self.model,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
            "session_total": self.session_total,
            "day_total": self.day_total,
            "session_limit": self.session_limit,
            "daily_limit": self.daily_limit,
            "decision": self.decision,
            "exit_code": self.exit_code,
            "message": self.message,
            "session_id": self.session_id,
            "limit_hit": self.limit_hit,
        }


class SpendGuard:
    """Charge model usage against session and daily budgets."""

    def __init__(
        self,
        ledger: Optional[AuditLedger] = None,
        pricing: Optional[Pricing] = None,
        budgets: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
        home: Optional[Path] = None,
    ) -> None:
        self.home = Path(home) if home else default_home()
        self.ledger = ledger or AuditLedger(home=self.home)
        self.pricing = pricing or Pricing.from_data({})
        budgets = budgets or {}
        self.session_limit = float(budgets.get("session_usd", 2.0) or 0.0)
        self.daily_limit = float(budgets.get("daily_usd", 10.0) or 0.0)
        self.warn_at = float(budgets.get("warn_at", 0.75) or 0.0)
        self._session_id = session_id or os.environ.get("AGENTGUARD_SESSION_ID") or None

    # -- session ------------------------------------------------------
    @property
    def session_id(self) -> str:
        if self._session_id:
            return self._session_id
        session_file = self.home / "session.json"
        if session_file.exists():
            try:
                data = json.loads(session_file.read_text(encoding="utf-8"))
                if data.get("id"):
                    self._session_id = str(data["id"])
                    return self._session_id
            except (json.JSONDecodeError, OSError):
                pass
        self._session_id = "s-" + datetime.now().strftime("%Y%m%d-%H%M") + "-" + secrets.token_hex(2)
        self._write_session(self._session_id)
        return self._session_id

    def reset_session(self) -> str:
        self._session_id = "s-" + datetime.now().strftime("%Y%m%d-%H%M") + "-" + secrets.token_hex(2)
        self._write_session(self._session_id)
        return self._session_id

    def _write_session(self, session_id: str) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        payload = {"id": session_id, "started_at": datetime.now().astimezone().isoformat(timespec="seconds")}
        path = self.home / "session.json"
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:  # pragma: no cover
            pass

    # -- spend --------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        session_id = self.session_id
        session_total = self.ledger.total_cost(session_id=session_id)
        day_total = self.ledger.total_cost(day=today_local())
        return {
            "session_id": session_id,
            "session_usd": session_total,
            "session_limit_usd": self.session_limit,
            "day_usd": day_total,
            "daily_limit_usd": self.daily_limit,
            "warn_at": self.warn_at,
            "session_remaining_usd": max(0.0, round(self.session_limit - session_total, 6)),
            "day_remaining_usd": max(0.0, round(self.daily_limit - day_total, 6)),
        }

    def charge(
        self,
        model: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read: int = 0,
        cache_write: int = 0,
        source: str = "cli",
        dry_run: bool = False,
    ) -> ChargeResult:
        session_id = self.session_id
        cost = self.pricing.cost(model, input_tokens, output_tokens, cache_read, cache_write)
        session_total = self.ledger.total_cost(session_id=session_id)
        day_total = self.ledger.total_cost(day=today_local())
        projected_session = round(session_total + cost, 6)
        projected_day = round(day_total + cost, 6)

        decision = "allow"
        limit_hit = ""
        message = f"${cost:.4f} on {self.pricing.resolve(model)[0]}"
        if self.session_limit and projected_session > self.session_limit + 1e-9:
            decision, limit_hit = "block", "session"
            message = (
                f"session budget exhausted: {_fmt(projected_session)} of {_fmt(self.session_limit)} "
                f"(this call {_fmt(cost)})"
            )
        elif self.daily_limit and projected_day > self.daily_limit + 1e-9:
            decision, limit_hit = "block", "daily"
            message = (
                f"daily budget exhausted: {_fmt(projected_day)} of {_fmt(self.daily_limit)} "
                f"(this call {_fmt(cost)})"
            )
        elif (self.session_limit and projected_session >= self.warn_at * self.session_limit) or (
            self.daily_limit and projected_day >= self.warn_at * self.daily_limit
        ):
            decision = "warn"
            message = f"approaching budget: {_fmt(projected_session)} of {_fmt(self.session_limit)} this session"

        if not dry_run:
            event = "budget_block" if decision == "block" else "spend"
            self.ledger.append(
                event,
                source=source,
                session=session_id,
                model=self.pricing.resolve(model)[0],
                input_tokens=int(input_tokens),
                output_tokens=int(output_tokens),
                cache_read=int(cache_read),
                cache_write=int(cache_write),
                cost_usd=0.0 if decision == "block" else cost,
                attempted_usd=cost if decision == "block" else None,
                session_total=session_total if decision == "block" else projected_session,
                day_total=day_total if decision == "block" else projected_day,
                decision=decision,
                limit=limit_hit or None,
                payload=payload_hash(f"{model}:{input_tokens}:{output_tokens}:{cost}"),
            )

        return ChargeResult(
            model=self.pricing.resolve(model)[0],
            input_tokens=int(input_tokens),
            output_tokens=int(output_tokens),
            cost_usd=cost,
            session_total=session_total if decision == "block" else projected_session,
            day_total=day_total if decision == "block" else projected_day,
            session_limit=self.session_limit,
            daily_limit=self.daily_limit,
            decision=decision,
            exit_code=2 if decision == "block" else 0,
            message=message,
            session_id=session_id,
            limit_hit=limit_hit,
        )


def _fmt(value: float) -> str:
    return f"${value:,.4f}"
