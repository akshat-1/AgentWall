"""Read models for the dashboard (plain dicts, JSON-ready). All text is returned raw: the UI escapes it."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from agentwall.audit import sessions as registry
from agentwall.dashboard.catalog import SEVERITY, describe
from agentwall.policy import snippets

MAX_TARGET = 2000


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["detail"] = json.loads(d.pop("detail_json") or "null") or {}
    return d


def notable(e: dict[str, Any]) -> bool:
    """Worth a threat card: not plainly allowed, would have been stopped (audit mode), or high risk."""
    if e["action_type"] == "session" and e["rule_id"] != "session.halt":
        return False
    return (e["decision"] != "AUTO_ALLOW" or (e.get("would_be") or "AUTO_ALLOW") != "AUTO_ALLOW"
            or e.get("risk_level") in ("high", "critical"))


def outcome(e: dict[str, Any]) -> str:
    res = (e.get("detail") or {}).get("resolution")
    if e["decision"] == "AUTO_BLOCK":
        return "blocked"
    if e["decision"] == "PROMPT_HUMAN":
        if res in ("allow_once", "allow_session", "session_cache", "recent_approval", "parent_grant",
                   "non_interactive_allow"):
            return "approved"
        return "denied"
    if (e.get("would_be") or "AUTO_ALLOW") != "AUTO_ALLOW":
        return "audit-only"  # audit mode: would have been stopped
    return "allowed"


def sessions(store) -> list[dict[str, Any]]:
    from agentwall.receipts.receipt import auto_path

    out = []
    for s in store.sessions(limit=200):
        reg = registry.read(s["session_id"]) or {}
        running = s.get("status") == "active" and registry.pid_alive(reg.get("supervisor_pid"))
        out.append({**s, "running": bool(running), "sandbox": reg.get("sandbox"), "adapter": reg.get("adapter"),
                    "receipt": auto_path(s["session_id"]).exists()})
    return out


def session(store, sid: str) -> dict[str, Any] | None:
    for s in sessions(store):
        if s["session_id"] == sid:
            return s
    return None


def events(store, sid: str, after: int = 0, limit: int = 5000) -> list[dict[str, Any]]:
    rows = store.conn.execute("SELECT * FROM events WHERE session_id=? AND seq>? ORDER BY seq LIMIT ?",
                              (sid, int(after), int(limit)))
    out = []
    for r in rows:
        e = _row(r)
        d = e.pop("detail")
        e["target"] = e["target"][:MAX_TARGET]
        e["resolution"] = d.get("resolution")
        e["outcome"] = outcome({**e, "detail": d})
        e["notable"] = notable(e)
        e.pop("chain", None)
        out.append(e)
    return out


def threats(store, sid: str) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in store.conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY seq", (sid,)):
        e = _row(r)
        if notable(e):
            groups[e["rule_id"]].append(e)
    cards = []
    for rule, evs in groups.items():
        sev = max((e.get("risk_level") or "low" for e in evs), key=lambda x: SEVERITY.get(x, 0))
        counts: dict[str, int] = defaultdict(int)
        for e in evs:
            counts[outcome(e)] += 1
        cards.append({
            "rule_id": rule, **describe(rule), "severity": sev, "count": len(evs), "outcomes": dict(counts),
            "first": evs[0]["timestamp"], "last": evs[-1]["timestamp"],
            "actors": sorted({e["actor"] for e in evs}),
            "examples": [{"event_id": e["event_id"], "seq": e["seq"], "target": e["target"][:300],
                          "reason": e["reason"][:400], "outcome": outcome(e)} for e in evs[:5]],
        })
    cards.sort(key=lambda c: (-SEVERITY.get(c["severity"], 0), -c["count"]))
    return cards


def event(store, event_id: str) -> dict[str, Any] | None:
    r = store.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
    if r is None:
        return None
    e = _row(r)
    ws = store.conn.execute("SELECT workspace FROM sessions WHERE session_id=?", (e["session_id"],)).fetchone()
    e["outcome"] = outcome(e)
    e["explain"] = describe(e["rule_id"])
    e["suggestions"] = snippets.suggest(e, ws[0] if ws else None)
    e["workspace"] = ws[0] if ws else None
    return e
