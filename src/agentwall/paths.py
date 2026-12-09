"""Filesystem locations used by AgentWall (all local, per-user).

Every location can be overridden by an environment variable so tests and
power users can isolate state:

* ``AGENTWALL_STATE_DIR``   – audit DB, session registry, snapshots
* ``AGENTWALL_CONFIG_DIR``  – global ``config.yaml``
* ``AGENTWALL_RUNTIME_DIR`` – control sockets & per-session scratch (keep short: AF_UNIX paths max ~104 bytes)
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def _xdg(var: str, default: str) -> Path:
    val = os.environ.get(var)
    return Path(val) if val else Path.home() / default


def state_dir() -> Path:
    override = os.environ.get("AGENTWALL_STATE_DIR")
    if override:
        return Path(override)
    return _xdg("XDG_STATE_HOME", ".local/state") / "agentwall"


def config_dir() -> Path:
    override = os.environ.get("AGENTWALL_CONFIG_DIR")
    if override:
        return Path(override)
    return _xdg("XDG_CONFIG_HOME", ".config") / "agentwall"


def runtime_dir() -> Path:
    override = os.environ.get("AGENTWALL_RUNTIME_DIR")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isdir(xdg):
        return Path(xdg) / "agentwall"
    return Path(tempfile.gettempdir()) / f"agentwall-{os.getuid()}"


def audit_db_path() -> Path:
    return state_dir() / "audit.db"


def sessions_dir() -> Path:
    return state_dir() / "sessions"


def snapshots_dir() -> Path:
    return state_dir() / "snapshots"


def global_config_path() -> Path:
    return config_dir() / "config.yaml"


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` (and parents) and make it 0700."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path
