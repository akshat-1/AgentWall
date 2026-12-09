"""``agentwall kill``: emergency halt of wrapped sessions."""

from __future__ import annotations

import os
import signal
import time

import click

from agentwall.audit import sessions
from agentwall.audit.schema import AuditEvent
from agentwall.audit.store import AuditStore
from agentwall.wrappers import procs


def _kill_one(s: dict) -> bool:
    sid = s["session_id"]
    sup = s.get("supervisor_pid")
    if sessions.pid_alive(sup):
        try:
            os.kill(sup, signal.SIGUSR2)  # supervisor performs logged emergency teardown
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if not sessions.pid_alive(sup):
                break
            time.sleep(0.05)
        if not sessions.pid_alive(sup):
            click.echo(f"killed session {sid}")
            return True
        click.echo(f"session {sid}: supervisor did not exit in time; forcing", err=True)
    # Supervisor gone or stuck: signal recorded process groups/pids directly.
    pgids = [p for p in [s.get("agent_pgid")] if p]
    pids = [*(s.get("mcp_pids") or []), *([sup] if sup else []), *procs.env_tagged("AGENTWALL_SESSION", sid)]
    killed = procs.kill_tree(sup or 0, extra_pids=pids, extra_pgids=pgids, emergency=True)
    try:
        store = AuditStore()
        store.insert([AuditEvent(session_id=sid, actor="agentwall", action_type="session", target="halt",
                                 decision="AUTO_ALLOW", rule_id="session.halt",
                                 reason="Emergency halt (supervisor unresponsive): processes killed directly.",
                                 detail={"pids": killed})])
        store.upsert_session(sid, status="killed")
        store.close()
    except Exception:
        pass
    sessions.update(sid, status="killed", ended_ts=time.time())
    click.echo(f"killed session {sid} ({len(killed)} process(es))")
    return True


def kill_sessions(session_id: str | None, kill_all: bool) -> int:
    active = sessions.list_sessions(active_only=True)
    if not active:
        click.echo("no active AgentWall sessions")
        return 1
    if kill_all:
        targets = active
    elif session_id:
        targets = [s for s in active if s["session_id"].startswith(session_id)]
        if not targets:
            click.echo(f"no active session matching {session_id!r}", err=True)
            return 1
    else:
        targets = [active[0]]  # most recent
    ok = all(_kill_one(s) for s in targets)
    return 0 if ok else 1
