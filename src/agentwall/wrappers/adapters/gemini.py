"""Gemini CLI adapter.

Gemini merges settings from system → user (~/.gemini/settings.json) →
workspace (.gemini/settings.json), with the *system* file taking precedence
and its path overridable via ``GEMINI_CLI_SYSTEM_SETTINGS_PATH``. We write a
per-session system settings file containing wrapped copies of every stdio MCP
server (same names, so they override). NOTE: unverified at runtime — Gemini
CLI was not installed on the development machine (see PROGRESS.md).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentwall.wrappers.adapters.base import AgentAdapter, AgentPrep, SessionInfo, wrap_stdio_server

PROVIDER_HOSTS = [
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "www.googleapis.com",
]
ENV_ALLOW = ["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_CLOUD_PROJECT",
             "GOOGLE_CLOUD_LOCATION", "GEMINI_*"]
SHELL_UNSET = ["GEMINI_API_KEY", "GOOGLE_API_KEY"]


def _load(path: Path) -> dict[str, Any]:
    try:
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


class GeminiAdapter(AgentAdapter):
    name = "gemini"
    binaries = ("gemini",)

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        servers: dict[str, Any] = {}
        servers.update(_load(session.home / ".gemini" / "settings.json").get("mcpServers") or {})
        servers.update(_load(session.workspace / ".gemini" / "settings.json").get("mcpServers") or {})
        wrapped: dict[str, Any] = {}
        names: list[str] = []
        for name, spec in servers.items():
            if isinstance(spec, dict):
                w = wrap_stdio_server(name, spec, session)
                if w is not None:
                    wrapped[name] = w
                    names.append(name)
        sys_settings = session.runtime_dir / "gemini-system-settings.json"
        sys_settings.write_text(json.dumps({"mcpServers": wrapped}, indent=2))
        return AgentPrep(
            argv=list(argv),
            env={"GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(sys_settings)},
            env_allow=list(ENV_ALLOW),
            shell_unset_env=list(SHELL_UNSET),
            rw_paths=[str(session.home / ".gemini")],
            agent_hosts=list(PROVIDER_HOSTS),
            wrapped_mcp=names,
            notes=["gemini adapter: MCP servers wrapped via system settings override (unverified: gemini not installed here)"],
        )
