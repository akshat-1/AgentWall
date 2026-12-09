"""Signed session receipts: a portable, tamper-evident record of what an agent session did.

A receipt is a JSON document with the session's metadata, a summary, every audit event (target and
reason optionally redacted to SHA-256 digests) with its hash-chain link, the chain head, and an
Ed25519 signature over the canonical JSON of all of that. ``verify()`` checks:

* the signature, and whether the signer is a trusted key (the local key, ``--key``, or
  ``receipts.trusted_keys`` in the config);
* the hash chain recomputed from the events, and its head;
* the summary recomputed from the events;
* when the session is in the local audit log, that the log agrees with the receipt (nothing
  deleted or edited since; events added later are reported, not failed).

The signing key lives in AgentWall's state dir (0600), which the sandbox hides from the agent.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentwall import __version__, paths
from agentwall.audit import chain
from agentwall.audit.schema import now_iso
from agentwall.receipts import ed25519

FORMAT = "agentwall-receipt/v1"
CONTEXT = b"agentwall-receipt-v1\n"  # domain separation: this key signs nothing else
APPROVED = ("allow_once", "allow_session")
DENIED = ("user_block", "timeout", "non_interactive_block")


class ReceiptError(Exception):
    pass


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ---------------------------------------------------------------------- keys
def key_file() -> Path:
    return paths.state_dir() / "keys" / "receipt-ed25519.key"


def load_signing_key(create: bool = True) -> tuple[bytes, bytes]:
    """(seed, public key) of this machine's receipt key, created on first use."""
    f = key_file()
    if f.exists():
        try:
            seed = bytes.fromhex(f.read_text().strip().rsplit(":", 1)[-1])
        except ValueError as exc:
            raise ReceiptError(f"{f}: corrupt receipt key") from exc
    elif create:
        paths.ensure_private_dir(f.parent)
        seed = os.urandom(32)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("ed25519-seed:" + seed.hex() + "\n")
    else:
        raise ReceiptError("no receipt signing key on this machine yet")
    return seed, ed25519.public_key(seed)


def local_public_key() -> bytes | None:
    try:
        return load_signing_key(create=False)[1]
    except ReceiptError:
        return None


def format_key(pub: bytes) -> str:
    return "ed25519:" + base64.b64encode(pub).decode()


def key_id(pub: bytes) -> str:
    return "awk_" + hashlib.sha256(pub).hexdigest()[:16]


def parse_key(text: str) -> bytes:
    """Accept ``ed25519:<base64>``, bare base64, 64 hex chars, or a file containing one of those."""
    t = text.strip()
    if t and os.path.isfile(os.path.expanduser(t)):
        lines = [ln.strip() for ln in Path(os.path.expanduser(t)).read_text().splitlines()]
        t = next((ln for ln in lines if ln and not ln.startswith("#")), "")
        t = t.split()[0] if t else t
    t = t.removeprefix("ed25519:")
    try:
        raw = bytes.fromhex(t) if len(t) == 64 else base64.b64decode(t, validate=True)
    except ValueError as exc:
        raise ReceiptError(f"not an Ed25519 public key: {text!r}") from exc
    if len(raw) != 32:
        raise ReceiptError(f"not an Ed25519 public key (expected 32 bytes): {text!r}")
    return raw


# ---------------------------------------------------------------------- build
def summarize(events: list[dict[str, Any]]) -> dict[str, Any]:
    decided = [e for e in events if e.get("action_type") != "session"]
    dec = Counter(e["decision"] for e in decided)
    res = Counter(e.get("resolution") for e in decided if e.get("resolution"))
    rules = Counter(e["rule_id"] for e in decided if e["decision"] != "AUTO_ALLOW"
                    or (e.get("would_be") or "AUTO_ALLOW") != "AUTO_ALLOW")
    return {
        "actions": len(decided),
        "allowed": dec.get("AUTO_ALLOW", 0),
        "prompted": dec.get("PROMPT_HUMAN", 0),
        "blocked": dec.get("AUTO_BLOCK", 0) + sum(res.get(r, 0) for r in DENIED),
        "approved_by_user": sum(res.get(r, 0) for r in APPROVED),
        "critical": sum(1 for e in decided if e.get("risk_level") == "critical"),
        "tainted": any(e.get("taint_state") == "TAINTED" for e in events),
        "snapshots": sum(1 for e in decided if e.get("snapshot_ref")),
        "rules": dict(sorted(rules.items())),
    }


def build(store, session_id: str, redact: bool = False) -> dict[str, Any]:
    srow = store.conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
    if not srow:
        raise ReceiptError(f"no session {session_id!r} in the audit log")
    s = dict(srow)
    rows = [dict(r) for r in store.conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY seq",
                                                (session_id,))]
    events: list[dict[str, Any]] = []
    env: dict[str, Any] = {}
    for i, r in enumerate(rows):
        detail = json.loads(r["detail_json"]) if r.get("detail_json") else {}
        e: dict[str, Any] = {"n": i}
        for k in ("event_id", "timestamp", "actor", "action_type", "decision", "rule_id", "risk_level",
                  "taint_state", "would_be", "chain"):
            e[k] = r.get(k)
        e["target_sha256"], e["reason_sha256"] = chain.digest(r["target"]), chain.digest(r["reason"])
        if not redact:
            e["target"], e["reason"] = r["target"], r["reason"]
        for k, v in (("snapshot_ref", r.get("snapshot_ref")), ("resolution", detail.get("resolution")),
                     ("exit_code", detail.get("exit_code"))):
            if v is not None:
                e[k] = v
        if r["action_type"] == "session" and r["target"] == "start":
            env = {k: detail.get(k) for k in ("adapter", "sandbox", "network", "wrapped_mcp", "interactive")}
            env["credentials"] = [c.get("name") for c in detail.get("broker") or [] if isinstance(c, dict)]
            env["policy_sha256"] = detail.get("policy_sha256")
            env["config_sources"] = [chain.digest(x) if redact else x for x in detail.get("config_sources") or []]
        events.append(e)
    walk = chain.recompute(session_id, [{**e, "session_id": session_id} for e in events])
    session = {
        "id": session_id, "kind": s.get("kind"), "preset": s.get("preset"), "status": s.get("status"),
        "started": s.get("started"), "ended": s.get("ended"), "exit_code": s.get("exit_code"),
        "command": chain.digest(s.get("command")) if redact else s.get("command"),
        "workspace": chain.digest(s.get("workspace")) if redact else s.get("workspace"),
    }
    return {
        "format": FORMAT, "issued_at": now_iso(), "agentwall_version": __version__, "redacted": redact,
        "session": session, "environment": env, "summary": summarize(events), "events": events,
        "chain": {"algo": chain.VERSION, "head": walk["head"], "count": walk["count"],
                  "intact": walk["ok"], "unchained": walk["unchained"]},
    }


def sign(body: dict[str, Any], seed: bytes) -> dict[str, Any]:
    pub = ed25519.public_key(seed)
    sig = ed25519.sign(seed, CONTEXT + canonical(body))
    return {**body, "signature": {"algo": "ed25519", "key_id": key_id(pub), "public_key": format_key(pub),
                                  "value": base64.b64encode(sig).decode()}}


def issue(store, session_id: str, redact: bool = False) -> dict[str, Any]:
    seed, _ = load_signing_key()
    return sign(build(store, session_id, redact), seed)


def save(doc: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=True)
        fh.write("\n")
    os.replace(tmp, path)
    return path


def receipts_dir() -> Path:
    return paths.state_dir() / "receipts"


def auto_path(session_id: str) -> Path:
    return receipts_dir() / f"{session_id}.json"


# ---------------------------------------------------------------------- verify
@dataclass
class Check:
    name: str
    status: str  # ok | fail | warn | info
    message: str


@dataclass
class Verification:
    checks: list[Check] = field(default_factory=list)
    signer: str | None = None
    trusted: bool = False

    def add(self, name: str, status: str, message: str) -> None:
        self.checks.append(Check(name, status, message))

    @property
    def valid(self) -> bool:
        return not any(c.status == "fail" for c in self.checks)

    @property
    def status(self) -> str:
        return "invalid" if not self.valid else "valid" if self.trusted else "untrusted"

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "signer": self.signer, "trusted": self.trusted,
                "checks": [c.__dict__ for c in self.checks]}


def verify(doc: Any, trusted_keys: list[bytes] | None = None, store=None) -> Verification:
    v = Verification()
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        v.add("format", "fail", f"not an AgentWall receipt (expected format {FORMAT})")
        return v
    body = {k: val for k, val in doc.items() if k != "signature"}
    sig = doc.get("signature") or {}
    try:
        pub = parse_key(str(sig.get("public_key", "")))
        value = base64.b64decode(str(sig.get("value", "")), validate=True)
    except (ReceiptError, ValueError):
        pub, value = b"", b""
    if pub and ed25519.verify(pub, CONTEXT + canonical(body), value):
        v.signer = key_id(pub)
        if sig.get("key_id") != v.signer:
            v.add("signature", "fail", f"key id {sig.get('key_id')!r} does not match the signing key ({v.signer})")
        else:
            v.add("signature", "ok", f"valid Ed25519 signature by {v.signer}")
        local = local_public_key()
        keys = list(trusted_keys or [])
        v.trusted = pub in keys or pub == local
        if v.trusted:
            v.add("signer", "ok", "signer is " + ("this machine's receipt key" if pub == local else "a trusted key"))
        else:
            v.add("signer", "warn", f"signer {v.signer} is not a trusted key (pass --key or add it to "
                                    "receipts.trusted_keys)")
    else:
        v.add("signature", "fail", "signature missing or invalid: the receipt was modified after signing")

    sid = str((body.get("session") or {}).get("id") or "")
    events = body.get("events") or []
    if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
        v.add("events", "fail", "malformed event list")
        return v
    bad_digest = [e.get("n") for e in events
                  if ("target" in e and chain.digest(e["target"]) != e.get("target_sha256"))
                  or ("reason" in e and chain.digest(e["reason"]) != e.get("reason_sha256"))]
    if bad_digest:
        v.add("events", "fail", f"event(s) {bad_digest[:5]} do not match their target/reason digests")
    walk = chain.recompute(sid, [{**e, "session_id": sid} for e in events])
    ch = body.get("chain") or {}
    if not walk["ok"]:
        v.add("chain", "fail", f"hash chain breaks at event {walk['first_bad']}")
    elif walk["head"] != ch.get("head") or walk["count"] != ch.get("count"):
        v.add("chain", "fail", "chain head or event count does not match the events")
    elif walk["unchained"]:
        v.add("chain", "warn", f"{walk['unchained']} event(s) predate hash chaining and are covered only by the "
                               "signature")
    else:
        v.add("chain", "ok", f"hash chain intact over {walk['count']} events")
    if summarize(events) != body.get("summary"):
        v.add("summary", "fail", "summary does not match the events")
    else:
        v.add("summary", "ok", "summary matches the events")

    if store is not None and sid:
        rows = [dict(r) for r in store.conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY seq", (sid,))]
        if not rows:
            v.add("audit-log", "info", "session not in the local audit log; verified from the receipt alone")
        else:
            n = len(events)
            full = chain.recompute(sid, rows)
            upto = chain.recompute(sid, rows[:n])
            if not full["ok"]:
                v.add("audit-log", "fail", f"local audit log was modified: its hash chain breaks at event "
                                           f"{full['first_bad']}")
            elif len(rows) < n:
                v.add("audit-log", "fail", f"local audit log has {len(rows)} events but the receipt lists {n}: "
                                           "events were deleted")
            elif upto["head"] != walk["head"]:
                v.add("audit-log", "fail", "receipt and local audit log disagree")
            elif len(rows) > n:
                v.add("audit-log", "info", f"matches the local audit log ({len(rows) - n} event(s) logged after "
                                           "the receipt was issued)")
            else:
                v.add("audit-log", "ok", "matches the local audit log")
    return v
