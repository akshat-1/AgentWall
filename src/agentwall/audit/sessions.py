"""Live session registry (JSON files) used by ``kill`` and clients.

The audit DB keeps history; this registry keeps *live* process facts
(supervisor pid, agent pgid, registered MCP proxy pids, socket path).
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

from agentwall import paths


def new_session_id() -> str:
    return uuid.uuid4().hex[:12]


def _path(session_id: str) -> Path:
    return paths.sessions_dir() / f"{session_id}.json"


def write(session_id: str, data: dict[str, Any]) -> None:
    d = paths.ensure_private_dir(paths.sessions_dir())
    tmp = d / f".{session_id}.json.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, _path(session_id))


def read(session_id: str) -> dict[str, Any] | None:
    try:
        return json.loads(_path(session_id).read_text())
    except (OSError, ValueError):
        return None


def update(session_id: str, **fields: Any) -> dict[str, Any]:
    data = read(session_id) or {"session_id": session_id}
    data.update(fields)
    write(session_id, data)
    return data


def add_pid(session_id: str, key: str, pid: int) -> None:
    data = read(session_id) or {"session_id": session_id}
    pids = list(data.get(key) or [])
    if pid not in pids:
        pids.append(pid)
    data[key] = pids
    write(session_id, data)


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Zombies count as dead.
    try:
        with open(f"/proc/{pid}/stat") as fh:
            state = fh.read().rsplit(")", 1)[1].split()[0]
        return state != "Z"
    except OSError:
        return True


def list_sessions(active_only: bool = False) -> list[dict[str, Any]]:
    d = paths.sessions_dir()
    out = []
    if not d.is_dir():
        return out
    for p in d.glob("*.json"):
        try:
            data = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        alive = data.get("status") == "active" and pid_alive(data.get("supervisor_pid"))
        data["alive"] = alive
        if active_only and not alive:
            continue
        out.append(data)
    out.sort(key=lambda d: d.get("started_ts", 0), reverse=True)
    return out


def resolve(prefix: str) -> dict[str, Any] | None:
    for s in list_sessions():
        if s.get("session_id", "").startswith(prefix):
            return s
    return None
