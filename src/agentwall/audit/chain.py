"""Per-session hash chain over the immutable part of each audit event.

``chain[i] = sha256(chain[i-1] + "\\n" + leaf(event_i))`` with a genesis value derived from the
session id. Deleting, reordering or editing a decision (who did what, what was decided, by which
rule) breaks every later link. Fields that are legitimately filled in after the decision
(snapshot refs, the exit code, the user's resolution) are not chained; signed receipts cover them.

The target and reason enter the chain as SHA-256 digests, so a receipt with those fields redacted
can still be verified.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

VERSION = "sha256-v1"
CHAINED = ("event_id", "session_id", "timestamp", "actor", "action_type", "decision", "rule_id",
           "taint_state", "risk_level", "would_be")


def digest(text: str | None) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "surrogatepass")).hexdigest()


def genesis(session_id: str) -> str:
    return hashlib.sha256(b"agentwall-audit-chain-v1\n" + session_id.encode("utf-8", "surrogatepass")).hexdigest()


def leaf(ev: dict[str, Any]) -> bytes:
    d = {k: ev.get(k) for k in CHAINED}
    d["target_sha256"] = ev.get("target_sha256") or digest(ev.get("target"))
    d["reason_sha256"] = ev.get("reason_sha256") or digest(ev.get("reason"))
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def link(prev: str, ev: dict[str, Any]) -> str:
    return hashlib.sha256(prev.encode() + b"\n" + leaf(ev)).hexdigest()


def recompute(session_id: str, events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Walk ``events`` (in order, each with its stored ``chain``) and report where the chain breaks."""
    prev = genesis(session_id)
    count = unchained = 0
    first_bad: int | None = None
    for i, ev in enumerate(events):
        count += 1
        stored = ev.get("chain")
        if stored is None:  # written before chaining existed
            unchained += 1
            continue
        prev = link(prev, ev)
        if stored != prev and first_bad is None:
            first_bad = i
    return {"ok": first_bad is None, "count": count, "head": prev, "unchained": unchained, "first_bad": first_bad}
