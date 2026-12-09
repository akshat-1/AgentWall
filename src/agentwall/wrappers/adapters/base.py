"""Agent adapter interface.

An adapter knows how to integrate one CLI agent: which argv to run, which
env vars / home dirs / API hosts it legitimately needs, and how to route its
MCP servers through ``agentwall mcp wrap`` — always via per-session copies
or CLI overrides, never by editing the user's real config files.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SessionInfo:
    session_id: str
    runtime_dir: Path
    workspace: Path
    sock: str
    home: Path = field(default_factory=Path.home)

    @property
    def agentwall_cmd(self) -> list[str]:
        return [sys.executable, "-m", "agentwall"]


@dataclass
class AgentPrep:
    argv: list[str]
    env: dict[str, str] = field(default_factory=dict)
    env_allow: list[str] = field(default_factory=list)  # secret-looking vars the agent itself needs
    shell_unset_env: list[str] = field(default_factory=list)  # never leak these into child shells
    rw_paths: list[str] = field(default_factory=list)
    ro_paths: list[str] = field(default_factory=list)
    agent_hosts: list[str] = field(default_factory=list)
    wrapped_mcp: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Exact shell command strings configured by the user/AgentWall (e.g. agent hook commands): still
    # evaluated by every guard, but never snapshotted.
    trusted_commands: list[str] = field(default_factory=list)
    # The agent's own telemetry/error-reporting hosts: blocked quietly (no prompt) unless allowlisted.
    quiet_block_hosts: list[str] = field(default_factory=list)
    # host:port of local services the agent itself needs (e.g. a local model router): network.allow_local
    local_endpoints: list[str] = field(default_factory=list)


class AgentAdapter:
    name = "generic"
    binaries: tuple[str, ...] = ()

    def detect(self, argv: list[str]) -> bool:
        return bool(argv) and os.path.basename(argv[0]) in self.binaries

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        return AgentPrep(argv=list(argv))


def wrap_stdio_server(name: str, spec: dict[str, Any], session: SessionInfo) -> dict[str, Any] | None:
    """Rewrite one ``{command,args,env}`` MCP server entry to run under ``agentwall mcp wrap``."""
    command = spec.get("command")
    if not command:
        return None  # HTTP/SSE servers: not wrapped in v0.1 (egress proxy still mediates them)
    args = [str(a) for a in (spec.get("args") or [])]
    if command == sys.executable and args[:3] == ["-m", "agentwall", "mcp"]:
        return dict(spec)  # already wrapped
    out = dict(spec)
    out["command"] = session.agentwall_cmd[0]
    allow = sum((["--env-allow", str(k)] for k in (spec.get("env") or {})), [])
    out["args"] = [*session.agentwall_cmd[1:], "mcp", "wrap", "--name", name, *allow, "--", str(command), *args]
    return out


def detect_adapter(argv: list[str], name: str | None = None) -> AgentAdapter:
    from agentwall.wrappers.adapters.claude_code import ClaudeCodeAdapter
    from agentwall.wrappers.adapters.codex import CodexAdapter
    from agentwall.wrappers.adapters.gemini import GeminiAdapter
    from agentwall.wrappers.adapters.generic import GenericAdapter
    from agentwall.wrappers.adapters.jcode import JcodeAdapter

    adapters: list[AgentAdapter] = [ClaudeCodeAdapter(), CodexAdapter(), GeminiAdapter(), JcodeAdapter()]
    if name and name != "auto":
        for a in [*adapters, GenericAdapter()]:
            if a.name == name:
                return a
        raise ValueError(f"unknown agent adapter {name!r}")
    for a in adapters:
        if a.detect(argv):
            return a
    return GenericAdapter()
