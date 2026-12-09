"""Canonical audit event schema (stable contract)."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

CANONICAL_FIELDS = (
    "event_id",
    "session_id",
    "timestamp",
    "actor",
    "action_type",
    "target",
    "decision",
    "rule_id",
    "taint_state",
    "snapshot_ref",
    "latency_ms",
)

# Extra (non-canonical) action types used for lifecycle bookkeeping.
LIFECYCLE_TYPES = ("session",)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_event_id() -> str:
    return uuid.uuid4().hex


@dataclass
class AuditEvent:
    session_id: str
    actor: str
    action_type: str
    target: str
    decision: str
    rule_id: str
    taint_state: str = "CLEAN"
    snapshot_ref: str | None = None
    latency_ms: float = 0.0
    event_id: str = field(default_factory=new_event_id)
    timestamp: str = field(default_factory=now_iso)
    ts: float = field(default_factory=time.time)
    risk_level: str = "low"
    reason: str = ""
    would_be: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    seq: int | None = None  # set when read back from the store
    chain: str | None = None  # hash-chain link (see audit/chain.py), set by the store

    def chain_fields(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "session_id": self.session_id, "timestamp": self.timestamp,
                "actor": self.actor, "action_type": self.action_type, "target": self.target,
                "decision": self.decision, "rule_id": self.rule_id, "taint_state": self.taint_state,
                "risk_level": self.risk_level, "reason": self.reason, "would_be": self.would_be}

    def canonical(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in CANONICAL_FIELDS}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def row(self) -> tuple[Any, ...]:
        return (
            self.event_id, self.session_id, self.timestamp, self.ts, self.actor, self.action_type,
            self.target, self.decision, self.rule_id, self.taint_state, self.snapshot_ref,
            self.latency_ms, self.risk_level, self.reason, self.would_be,
            json.dumps(self.detail, default=str) if self.detail else None,
        )

    @classmethod
    def from_row(cls, row: Any) -> "AuditEvent":
        d = dict(row)
        detail = d.pop("detail_json", None)
        return cls(**d, detail=json.loads(detail) if detail else {})
