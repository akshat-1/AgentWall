"""Shared contracts: decisions, risk levels, actions and guard results.

These types are stable across phases. Every guard returns a ``GuardResult``;
the engine folds them into a single ``Verdict`` that is logged as an
``AuditEvent`` (see ``agentwall.audit.schema``).
"""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from typing import Any


class Decision(str, enum.Enum):
    AUTO_ALLOW = "AUTO_ALLOW"
    PROMPT_HUMAN = "PROMPT_HUMAN"
    AUTO_BLOCK = "AUTO_BLOCK"

    @property
    def severity(self) -> int:
        return _DECISION_SEVERITY[self]


_DECISION_SEVERITY = {
    Decision.AUTO_ALLOW: 0,
    Decision.PROMPT_HUMAN: 1,
    Decision.AUTO_BLOCK: 2,
}


class RiskLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def severity(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class ActionType(str, enum.Enum):
    SHELL = "shell"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    NETWORK = "network"
    MCP_CALL = "mcp_call"


class TaintState(str, enum.Enum):
    CLEAN = "CLEAN"
    TAINTED = "TAINTED"


@dataclass
class Action:
    """One intercepted action an agent or MCP server wants to perform."""

    actor: str  # "agent" or "mcp:<server>"
    action_type: ActionType
    target: str  # command string, path, URL/host, or MCP tool name
    payload: Any = None  # tool args, HTTP body, etc.
    cwd: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["action_type"] = self.action_type.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Action":
        return cls(
            actor=str(d.get("actor") or "agent"),
            action_type=ActionType(d["action_type"]),
            target=str(d.get("target") or ""),
            payload=d.get("payload"),
            cwd=d.get("cwd"),
            meta=dict(d.get("meta") or {}),
        )


@dataclass
class GuardResult:
    decision: Decision
    rule_id: str
    risk_level: RiskLevel
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def allow(cls, rule_id: str, reason: str, **details: Any) -> "GuardResult":
        return cls(Decision.AUTO_ALLOW, rule_id, RiskLevel.LOW, reason, details)

    @classmethod
    def prompt(cls, rule_id: str, reason: str, risk: RiskLevel = RiskLevel.MEDIUM, **details: Any) -> "GuardResult":
        return cls(Decision.PROMPT_HUMAN, rule_id, risk, reason, details)

    @classmethod
    def block(cls, rule_id: str, reason: str, risk: RiskLevel = RiskLevel.HIGH, **details: Any) -> "GuardResult":
        return cls(Decision.AUTO_BLOCK, rule_id, risk, reason, details)


@dataclass
class Verdict:
    """Final engine output for one action (after preset enforcement)."""

    decision: Decision  # effective decision
    rule_id: str
    risk_level: RiskLevel
    reason: str
    would_be: Decision  # decision before audit-mode downgrade
    latency_ms: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[GuardResult] = field(default_factory=list)

    @property
    def enforced(self) -> bool:
        return self.decision == self.would_be

    def to_wire(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "rule_id": self.rule_id,
            "risk_level": self.risk_level.value,
            "reason": self.reason,
            "would_be": self.would_be.value,
            "latency_ms": round(self.latency_ms, 3),
        }
