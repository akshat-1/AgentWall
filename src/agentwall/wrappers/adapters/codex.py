"""Codex CLI adapter.

MCP servers live in ``$CODEX_HOME/config.toml`` (``[mcp_servers.<name>]``).
We never edit that file: each stdio server is re-pointed through Codex's
``-c key=value`` (TOML-valued) override flags. Shell commands are covered by
the shim/overlay. NOTE: verified against documented config format only —
Codex was not installed on the development machine (see PROGRESS.md).
"""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

from agentwall.wrappers.adapters.base import AgentAdapter, AgentPrep, SessionInfo, wrap_stdio_server

PROVIDER_HOSTS = ["api.openai.com", "chatgpt.com", "auth.openai.com", "ab.chatgpt.com"]
ENV_ALLOW = ["OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_ORG_ID", "CODEX_HOME", "CODEX_*"]
SHELL_UNSET = ["OPENAI_API_KEY"]


def _toml_value(v) -> str:
    # JSON string/array syntax is valid TOML for strings and string arrays.
    return json.dumps(v)


class CodexAdapter(AgentAdapter):
    name = "codex"
    binaries = ("codex",)

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        codex_home = Path(os.environ.get("CODEX_HOME") or session.home / ".codex")
        servers = {}
        cfg_path = codex_home / "config.toml"
        if cfg_path.is_file():
            try:
                servers = (tomllib.loads(cfg_path.read_text()).get("mcp_servers") or {})
            except (OSError, tomllib.TOMLDecodeError):
                servers = {}
        overrides: list[str] = []
        names: list[str] = []
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            w = wrap_stdio_server(name, spec, session)
            if w is None:
                continue
            overrides += ["-c", f"mcp_servers.{name}.command={_toml_value(w['command'])}",
                          "-c", f"mcp_servers.{name}.args={_toml_value(w['args'])}"]
            names.append(name)
        return AgentPrep(
            argv=[argv[0], *overrides, *argv[1:]],
            env_allow=list(ENV_ALLOW),
            shell_unset_env=list(SHELL_UNSET),
            rw_paths=[str(codex_home)],
            agent_hosts=list(PROVIDER_HOSTS),
            wrapped_mcp=names,
            notes=["codex adapter: MCP servers wrapped via -c overrides (unverified: codex not installed here)"],
        )
