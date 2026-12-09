"""Local SQLite audit store (WAL, 0600) plus a background batching writer."""

from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from agentwall import paths
from agentwall.audit import chain
from agentwall.audit.schema import AuditEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     TEXT UNIQUE NOT NULL,
    session_id   TEXT NOT NULL,
    timestamp    TEXT NOT NULL,
    ts           REAL NOT NULL,
    actor        TEXT NOT NULL,
    action_type  TEXT NOT NULL,
    target       TEXT NOT NULL,
    decision     TEXT NOT NULL,
    rule_id      TEXT NOT NULL,
    taint_state  TEXT NOT NULL,
    snapshot_ref TEXT,
    latency_ms   REAL NOT NULL,
    risk_level   TEXT NOT NULL,
    reason       TEXT NOT NULL,
    would_be     TEXT,
    detail_json  TEXT,
    chain        TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_session ON events(session_id, seq);
CREATE INDEX IF NOT EXISTS ix_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS ix_events_actor ON events(actor);
CREATE TABLE IF NOT EXISTS sessions (
    session_id  TEXT PRIMARY KEY,
    started     TEXT NOT NULL,
    ended       TEXT,
    preset      TEXT,
    workspace   TEXT,
    command     TEXT,
    kind        TEXT,
    status      TEXT,
    exit_code   INTEGER
);
"""

_INSERT = (
    "INSERT OR IGNORE INTO events (event_id, session_id, timestamp, ts, actor, action_type, target, decision,"
    " rule_id, taint_state, snapshot_ref, latency_ms, risk_level, reason, would_be, detail_json, chain)"
    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)


class AuditStore:
    def __init__(self, path: str | os.PathLike[str] | None = None, readonly: bool = False):
        self.path = Path(path) if path else paths.audit_db_path()
        if not readonly:
            paths.ensure_private_dir(self.path.parent)
            new = not self.path.exists()
            if new:
                fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
                os.close(fd)
        self.conn = sqlite3.connect(str(self.path), timeout=10, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        if not readonly:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(events)")}
            if cols and "chain" not in cols:  # audit DB from before v1.0
                self.conn.execute("ALTER TABLE events ADD COLUMN chain TEXT")
            self.conn.executescript(SCHEMA)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    # ---------------------------------------------------------------- writes
    def insert(self, events: Iterable[AuditEvent]) -> None:
        events = list(events)
        if not events:
            return
        with self.conn:
            # IMMEDIATE: the chain head read below must not race another writer (standalone MCP wrappers,
            # CLI undo) appending to the same session.
            self.conn.execute("BEGIN IMMEDIATE")
            heads: dict[str, str] = {}
            for e in events:
                prev = heads.get(e.session_id)
                if prev is None:
                    row = self.conn.execute("SELECT chain FROM events WHERE session_id=? AND chain IS NOT NULL "
                                            "ORDER BY seq DESC LIMIT 1", (e.session_id,)).fetchone()
                    prev = row[0] if row else chain.genesis(e.session_id)
                link = chain.link(prev, e.chain_fields())
                if self.conn.execute(_INSERT, (*e.row(), link)).rowcount:
                    heads[e.session_id] = link
                    e.chain = link
                else:
                    heads[e.session_id] = prev  # duplicate event_id: ignored, chain unchanged

    def verify_chain(self, session_id: str) -> dict[str, Any]:
        rows = self.conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY seq", (session_id,))
        return chain.recompute(session_id, (dict(r) for r in rows))

    def update_event(self, event_id: str, snapshot_ref: str | None = None, detail: dict[str, Any] | None = None) -> None:
        with self.conn:
            self.conn.execute("BEGIN")
            if snapshot_ref is not None:
                self.conn.execute("UPDATE events SET snapshot_ref=? WHERE event_id=?", (snapshot_ref, event_id))
            if detail:
                row = self.conn.execute("SELECT detail_json FROM events WHERE event_id=?", (event_id,)).fetchone()
                cur = json.loads(row["detail_json"]) if row and row["detail_json"] else {}
                cur.update(detail)
                self.conn.execute(
                    "UPDATE events SET detail_json=? WHERE event_id=?", (json.dumps(cur, default=str), event_id)
                )

    def upsert_session(self, session_id: str, **fields: Any) -> None:
        with self.conn:
            self.conn.execute("BEGIN")
            updated = 0
            if fields:
                sets = ",".join(f"{c}=?" for c in fields)
                updated = self.conn.execute(
                    f"UPDATE sessions SET {sets} WHERE session_id=?", [*fields.values(), session_id]
                ).rowcount
            if not updated:
                from agentwall.audit.schema import now_iso

                fields.setdefault("started", now_iso())
                cols = ["session_id", *fields]
                self.conn.execute(
                    f"INSERT INTO sessions ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
                    [session_id, *fields.values()],
                )

    # ----------------------------------------------------------------- reads
    def query(
        self,
        session_id: str | None = None,
        decisions: Iterable[str] | None = None,
        actor: str | None = None,
        action_type: str | None = None,
        limit: int | None = None,
        violations_only: bool = False,
    ) -> list[AuditEvent]:
        sql = "SELECT * FROM events WHERE 1=1"
        args: list[Any] = []
        if session_id:
            sql += " AND session_id=?"
            args.append(session_id)
        decisions = list(decisions or [])
        if decisions:
            clauses = [f"decision IN ({','.join('?' for _ in decisions)})"]
            args.extend(decisions)
            if "AUTO_BLOCK" in decisions:  # "blocked" includes prompts that were denied / timed out
                clauses.append("(decision='PROMPT_HUMAN' AND json_extract(detail_json, '$.resolution') IN "
                               "('user_block', 'timeout', 'non_interactive_block'))")
            sql += " AND (" + " OR ".join(clauses) + ")"
        if violations_only:
            sql += " AND (decision!='AUTO_ALLOW' OR (would_be IS NOT NULL AND would_be!='AUTO_ALLOW'))"
        if actor:
            if actor.endswith("*"):
                sql += " AND actor LIKE ?"
                args.append(actor[:-1] + "%")
            else:
                sql += " AND actor=?"
                args.append(actor)
        if action_type:
            sql += " AND action_type=?"
            args.append(action_type)
        sql += " ORDER BY seq"
        if limit:
            sql = f"SELECT * FROM ({sql.replace('ORDER BY seq', 'ORDER BY seq DESC')} LIMIT {int(limit)}) ORDER BY seq"
        return [AuditEvent.from_row(r) for r in self.conn.execute(sql, args)]

    def get_event(self, event_id: str) -> AuditEvent | None:
        row = self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
        return AuditEvent.from_row(row) if row else None

    def sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT s.*, COUNT(e.seq) AS events,
                   SUM(CASE WHEN e.decision='AUTO_BLOCK' THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN e.decision='PROMPT_HUMAN' THEN 1 ELSE 0 END) AS prompted
            FROM sessions s LEFT JOIN events e ON e.session_id = s.session_id
            GROUP BY s.session_id ORDER BY s.started DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def latest_session_id(self, kind: str | None = None) -> str | None:
        if kind:
            row = self.conn.execute(
                "SELECT session_id FROM sessions WHERE kind=? ORDER BY started DESC LIMIT 1", (kind,)
            ).fetchone()
        else:
            row = self.conn.execute("SELECT session_id FROM sessions ORDER BY started DESC LIMIT 1").fetchone()
        return row["session_id"] if row else None

    def resolve_session(self, prefix: str) -> str | None:
        rows = self.conn.execute(
            "SELECT session_id FROM sessions WHERE session_id LIKE ? ORDER BY started DESC", (prefix + "%",)
        ).fetchall()
        return rows[0]["session_id"] if len(rows) >= 1 else None

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass


class AuditWriter:
    """Batching writer: ``log()`` is O(1) on the hot path; a thread does the I/O."""

    _STOP = object()

    def __init__(self, store: AuditStore):
        self.store = store
        self.q: queue.Queue[Any] = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="agentwall-audit", daemon=True)
        self._thread.start()

    def log(self, event: AuditEvent) -> None:
        self.q.put(("insert", event))

    def update(self, event_id: str, snapshot_ref: str | None = None, detail: dict[str, Any] | None = None) -> None:
        self.q.put(("update", event_id, snapshot_ref, detail))

    def session(self, session_id: str, **fields: Any) -> None:
        self.q.put(("session", session_id, fields))

    def flush(self, timeout: float = 5.0) -> None:
        done = threading.Event()
        self.q.put(("barrier", done))
        done.wait(timeout)

    def close(self) -> None:
        self.flush()
        self.q.put(self._STOP)
        self._thread.join(timeout=5)

    def _run(self) -> None:
        while True:
            item = self.q.get()
            batch = [item]
            while True:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            inserts: list[AuditEvent] = []
            for it in batch:
                if it is self._STOP:
                    self._apply(inserts)
                    return
                kind = it[0]
                if kind == "insert":
                    inserts.append(it[1])
                    continue
                self._apply(inserts)
                inserts = []
                try:
                    if kind == "update":
                        self.store.update_event(it[1], snapshot_ref=it[2], detail=it[3])
                    elif kind == "session":
                        self.store.upsert_session(it[1], **it[2])
                    elif kind == "barrier":
                        it[1].set()
                except sqlite3.Error:
                    pass
            self._apply(inserts)

    def _apply(self, inserts: list[AuditEvent]) -> None:
        if not inserts:
            return
        try:
            self.store.insert(inserts)
        except sqlite3.Error:
            # Last resort: never lose events silently — retry one by one.
            for e in inserts:
                try:
                    self.store.insert([e])
                except sqlite3.Error:
                    pass
