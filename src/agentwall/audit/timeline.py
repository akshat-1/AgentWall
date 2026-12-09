"""Human-readable rendering of audit timelines."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterable

import click

from agentwall.audit.schema import AuditEvent

_DECISION_STYLE = {
    "AUTO_ALLOW": ("ALLOW", "green"),
    "PROMPT_HUMAN": ("PROMPT", "yellow"),
    "AUTO_BLOCK": ("BLOCK", "red"),
    "USER_ALLOW": ("ALLOWED", "cyan"),
    "USER_BLOCK": ("DENIED", "magenta"),
}


def _short_time(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%H:%M:%S.%f")[:-3]
    except ValueError:
        return iso


def _trunc(s: str, n: int) -> str:
    s = s.replace("\n", "⏎ ")
    return s if len(s) <= n else s[: n - 1] + "…"


def format_event(e: AuditEvent, color: bool = True, width: int = 72) -> str:
    label, fg = _DECISION_STYLE.get(e.decision, (e.decision, "white"))
    resolution = e.detail.get("resolution") if e.detail else None
    if resolution:
        label = f"{label}→{resolution}"
    if e.would_be and e.would_be != e.decision and e.would_be != "AUTO_ALLOW":
        would = _DECISION_STYLE.get(e.would_be, (e.would_be, ""))[0]
        label = f"{label}(audit:{would})"
    dec = click.style(f"{label:<14}", fg=fg, bold=True) if color else f"{label:<14}"
    snap = f" [step {e.snapshot_ref}]" if e.snapshot_ref else ""
    line = (
        f"{_short_time(e.timestamp)}  {dec} {e.actor:<14} {e.action_type:<10} "
        f"{_trunc(e.target, width)}{snap}"
    )
    if e.rule_id not in ("default.allow",) and (e.decision != "AUTO_ALLOW" or e.would_be not in (None, "AUTO_ALLOW")):
        rule = f"      ↳ {e.rule_id}: {e.reason}"
        line += "\n" + (click.style(rule, dim=True) if color else rule)
    return line


def render_timeline(events: Iterable[AuditEvent], color: bool = True) -> str:
    lines = [format_event(e, color=color) for e in events]
    return "\n".join(lines) if lines else "(no matching events)"


def render_json(events: Iterable[AuditEvent]) -> str:
    return "\n".join(json.dumps(e.to_dict(), default=str) for e in events)


def render_sessions(rows: list[dict[str, Any]], color: bool = True) -> str:
    if not rows:
        return "(no sessions recorded yet)"
    out = [f"{'SESSION':<14} {'STARTED':<20} {'PRESET':<9} {'STATUS':<8} {'EVENTS':>6} {'BLOCK':>5} {'PROMPT':>6}  COMMAND"]
    for r in rows:
        started = r.get("started") or ""
        try:
            started = datetime.fromisoformat(started).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
        out.append(
            f"{r['session_id']:<14} {started:<20} {str(r.get('preset') or ''):<9} {str(r.get('status') or ''):<8} "
            f"{r.get('events') or 0:>6} {r.get('blocked') or 0:>5} {r.get('prompted') or 0:>6}  "
            f"{_trunc(str(r.get('command') or ''), 50)}"
        )
    return "\n".join(out)
