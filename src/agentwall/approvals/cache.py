"""Session allow-cache with *scoped* keys.

"Allow for this session" never means "allow everything": the approval is
bound to a scope derived from the action:

* shell      → command head (+ subcommand for git/npm/pip/cargo/…)  e.g. ``git push``
* network    → host (and port)                                       e.g. ``example.com:443``
* file_*     → parent directory                                     e.g. ``/repo/.github/workflows``
* mcp_call   → server + tool                                        e.g. ``mcp:github/create_issue``
"""

from __future__ import annotations

import os
import shlex
import threading
import time
from urllib.parse import urlsplit

from agentwall.policy.models import Action, ActionType

_SUBCOMMAND_TOOLS = {
    "git", "npm", "pnpm", "yarn", "pip", "pip3", "cargo", "go", "docker", "kubectl", "gh",
    "uv", "poetry", "make", "brew", "apt", "dnf", "pacman", "systemctl",
}
_WRAPPERS = {"sudo", "env", "nice", "nohup", "time", "command", "exec", "xargs", "timeout"}


def shell_scope(command: str) -> str:
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    # first simple command only
    for i, t in enumerate(tokens):
        if t in ("&&", "||", ";", "|", "&"):
            tokens = tokens[:i]
            break
    while tokens and ("=" in tokens[0] and not tokens[0].startswith("=")):
        tokens = tokens[1:]  # VAR=value prefixes
    while tokens and tokens[0] in _WRAPPERS:
        tokens = tokens[1:]
    if not tokens:
        return command.strip()[:80]
    head = os.path.basename(tokens[0])
    if head in _SUBCOMMAND_TOOLS:
        for t in tokens[1:]:
            if not t.startswith("-"):
                return f"{head} {t}"
    return head


def network_scope(target: str) -> str:
    if "://" in target:
        parts = urlsplit(target)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return f"{host}:{port}"
    return target.lower()


def scope_key(action: Action) -> str:
    t = action.action_type
    if t == ActionType.SHELL:
        scope = shell_scope(action.target)
    elif t == ActionType.NETWORK:
        scope = network_scope(action.target)
    elif t in (ActionType.FILE_READ, ActionType.FILE_WRITE):
        scope = os.path.dirname(os.path.abspath(action.target)) if action.target else ""
    elif t == ActionType.MCP_CALL:
        scope = action.target
    else:  # pragma: no cover
        scope = action.target
    return f"{action.actor}|{t.value}|{scope}"


def describe_scope(action: Action) -> str:
    return scope_key(action).split("|", 2)[2]


class AllowCache:
    def __init__(self) -> None:
        self._keys: dict[str, float] = {}
        self._once: list[tuple[str, str, float]] = []  # (action_type, exact target, expiry)
        self._lock = threading.Lock()

    def add_session(self, action: Action) -> str:
        key = scope_key(action)
        with self._lock:
            self._keys[key] = time.time()
        return key

    def allows(self, action: Action) -> bool:
        with self._lock:
            return scope_key(action) in self._keys

    def add_recent(self, action: Action, ttl: float = 30.0) -> None:
        """Remember a human-approved exact command briefly (dedupes hook + shim prompts)."""
        with self._lock:
            self._once.append((action.action_type.value, action.target, time.time() + ttl))

    def recent_covers(self, action: Action) -> bool:
        """One-time match: an approved command is consumed by the first shell that embeds it.

        Agents such as Claude Code approve ``cmd`` in a hook and then run it via a
        wrapper (``bash -c "… eval 'cmd' …"``); this lets that single wrapper
        through without a second prompt, and nothing else.
        """
        now = time.time()
        with self._lock:
            self._once = [o for o in self._once if o[2] > now]
            for i, (typ, target, _) in enumerate(self._once):
                if typ == action.action_type.value and target and (
                    target == action.target or (len(target) >= 2 and target in action.target)
                ):
                    del self._once[i]
                    return True
        return False

    def keys(self) -> list[str]:
        with self._lock:
            return sorted(self._keys)
