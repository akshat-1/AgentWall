"""Deterministic policy engine.

``PolicyEngine.evaluate(action)`` runs every registered guard synchronously,
folds the results (most severe wins) and applies preset semantics:

* ``enforce: false`` (audit preset) → effective decision is always AUTO_ALLOW,
  but ``would_be`` records what enforcement would have done.
* A guard that raises → ``internal.error``: PROMPT_HUMAN when
  ``fail_mode: closed`` (balanced/strict), AUTO_ALLOW when ``open`` (audit).
"""

from __future__ import annotations

import os
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Protocol

from agentwall.policy.models import Action, ActionType, Decision, GuardResult, RiskLevel, Verdict
from agentwall.policy.schema import PolicyConfig


@dataclass
class EvalContext:
    config: PolicyConfig
    workspace: Path
    home: Path = field(default_factory=Path.home)
    extra_rw: list[str] = field(default_factory=list)  # adapter-required writable paths (e.g. ~/.claude)
    extra_ro: list[str] = field(default_factory=list)
    agent_hosts: list[str] = field(default_factory=list)  # provider API hosts the agent itself needs
    quiet_block_hosts: list[str] = field(default_factory=list)  # agent telemetry: block without prompting
    agent_local: list[str] = field(default_factory=list)  # host:port of the agent's own local services
    known_secrets: dict[str, str] = field(default_factory=dict)
    broker_placeholders: list[str] = field(default_factory=list)  # credential-broker placeholders (not secrets)  # name -> value of scrubbed env secrets
    session_state: dict[str, Any] = field(default_factory=dict)


class Guard(Protocol):
    name: str
    handles: frozenset[ActionType]

    def check(self, action: Action, ctx: EvalContext) -> GuardResult | None: ...


def _rank(r: GuardResult) -> tuple[int, int]:
    return (r.decision.severity, r.risk_level.severity)


class PolicyEngine:
    def __init__(self, ctx: EvalContext, guards: Iterable[Guard] | None = None):
        self.ctx = ctx
        if guards is None:
            from agentwall.guards import default_guards

            guards = default_guards(ctx)
        self.guards: list[Guard] = list(guards)

    @property
    def config(self) -> PolicyConfig:
        return self.ctx.config

    def evaluate(self, action: Action) -> Verdict:
        t0 = time.perf_counter()
        results: list[GuardResult] = []
        for guard in self.guards:
            if action.action_type not in guard.handles:
                continue
            try:
                res = guard.check(action, self.ctx)
            except Exception as exc:  # fail-closed handling below
                res = self._internal_error(guard, exc)
            if res is not None:
                results.append(res)
        verdict = self._fold(results)
        verdict.latency_ms = (time.perf_counter() - t0) * 1000.0
        return verdict

    def _internal_error(self, guard: Guard, exc: BaseException) -> GuardResult:
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        if self.config.fail_mode == "open":
            return GuardResult(
                Decision.AUTO_ALLOW, "internal.error", RiskLevel.HIGH,
                f"Guard '{guard.name}' failed ({detail}); allowed because fail_mode is open.",
                {"guard": guard.name, "error": detail},
            )
        return GuardResult(
            Decision.PROMPT_HUMAN, "internal.error", RiskLevel.HIGH,
            f"Guard '{guard.name}' failed ({detail}), so AgentWall cannot verify this action is safe.",
            {"guard": guard.name, "error": detail},
        )

    def _fold(self, results: list[GuardResult]) -> Verdict:
        if not results:
            worst = GuardResult.allow("default.allow", "No rule matched; allowed by default.")
        else:
            worst = max(results, key=_rank)
        would_be = worst.decision
        effective = would_be if self.config.enforce else Decision.AUTO_ALLOW
        return Verdict(
            decision=effective,
            rule_id=worst.rule_id,
            risk_level=worst.risk_level,
            reason=worst.reason,
            would_be=would_be,
            details=dict(worst.details),
            findings=[r for r in results if r.decision != Decision.AUTO_ALLOW or r is worst],
        )


def build_context(config: PolicyConfig, workspace: str | os.PathLike[str], **kw: Any) -> EvalContext:
    return EvalContext(config=config, workspace=Path(workspace).resolve(), **kw)
