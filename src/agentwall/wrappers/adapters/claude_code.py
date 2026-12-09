"""Claude Code adapter.

* Injects a per-session settings file via ``--settings`` whose PreToolUse /
  PostToolUse hooks call ``agentwall hook claude pre|post``. Those hooks map
  Bash / Read / Write / Edit / WebFetch / mcp__* tool calls onto AgentWall
  actions and answer with a permission decision.
* Rewrites every stdio MCP server (user, local and project scope, plus any
  ``--mcp-config`` files) into a per-session config wrapped with
  ``agentwall mcp wrap`` and passes it with ``--mcp-config … --strict-mcp-config``.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

from agentwall.wrappers.adapters.base import AgentAdapter, AgentPrep, SessionInfo, wrap_stdio_server

PROVIDER_HOSTS = [
    "api.anthropic.com",
    "statsig.anthropic.com",
    "console.anthropic.com",
    "claude.ai",
    "platform.claude.com",
    "mcp-proxy.anthropic.com",
]
ENV_ALLOW = [
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_*", "CLAUDE_CONFIG_DIR", "DISABLE_*",
]
SHELL_UNSET = ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"]
# Claude Code's telemetry / error reporting: blocked quietly instead of prompting on every launch.
TELEMETRY_HOSTS = ["*.datadoghq.com", "datadoghq.com", "*.sentry.io", "sentry.io"]


def configured_hook_commands(session: SessionInfo) -> list[str]:
    """Hook commands from the user's Claude settings (user + project scope), as Claude will run them."""
    out: list[str] = []
    for f in (session.home / ".claude" / "settings.json", session.home / ".claude" / "settings.local.json",
              session.workspace / ".claude" / "settings.json", session.workspace / ".claude" / "settings.local.json"):
        hooks = _load_json(f).get("hooks") or {}
        if not isinstance(hooks, dict):
            continue
        for groups in hooks.values():
            for g in groups if isinstance(groups, list) else []:
                for h in (g.get("hooks") or []) if isinstance(g, dict) else []:
                    if isinstance(h, dict) and isinstance(h.get("command"), str):
                        out.append(h["command"])
    return out


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def collect_mcp_servers(session: SessionInfo, extra_files: list[str]) -> dict[str, dict[str, Any]]:
    servers: dict[str, dict[str, Any]] = {}
    user_cfg = _load_json(session.home / ".claude.json")
    servers.update(user_cfg.get("mcpServers") or {})
    proj = (user_cfg.get("projects") or {}).get(str(session.workspace)) or {}
    servers.update(proj.get("mcpServers") or {})
    servers.update(_load_json(session.workspace / ".mcp.json").get("mcpServers") or {})
    for f in extra_files:
        p = Path(f)
        if p.is_file():
            servers.update(_load_json(p).get("mcpServers") or {})
        else:
            try:
                servers.update((json.loads(f) or {}).get("mcpServers") or {})
            except ValueError:
                pass
    return servers


class ClaudeCodeAdapter(AgentAdapter):
    name = "claude"
    binaries = ("claude", "claude-code")

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        argv = list(argv)
        # Pull out user-supplied --mcp-config values so we can wrap them too.
        extra_cfg: list[str] = []
        cleaned: list[str] = [argv[0]]
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--mcp-config":
                i += 1
                while i < len(argv) and not argv[i].startswith("-"):
                    extra_cfg.append(argv[i])
                    i += 1
                continue
            if a.startswith("--mcp-config="):
                extra_cfg.append(a.split("=", 1)[1])
                i += 1
                continue
            if a == "--strict-mcp-config":
                i += 1
                continue
            cleaned.append(a)
            i += 1

        hook = " ".join(shlex.quote(x) for x in [*session.agentwall_cmd, "hook", "claude"])
        sock_arg = f"--sock {shlex.quote(session.sock)}"
        settings = {
            "hooks": {
                "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"{hook} pre {sock_arg}", "timeout": 600}]}],
                "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"{hook} post {sock_arg}", "timeout": 120}]}],
                "UserPromptSubmit": [{"hooks": [{"type": "command", "command": f"{hook} prompt {sock_arg}", "timeout": 30}]}],
            }
        }
        own_hooks = [f"{hook} pre {sock_arg}", f"{hook} post {sock_arg}", f"{hook} prompt {sock_arg}"]
        settings_path = session.runtime_dir / "claude-settings.json"
        settings_path.write_text(json.dumps(settings, indent=2))

        servers = collect_mcp_servers(session, extra_cfg)
        wrapped: dict[str, Any] = {}
        names: list[str] = []
        notes: list[str] = []
        for name, spec in servers.items():
            w = wrap_stdio_server(name, spec, session)
            if w is None:
                wrapped[name] = spec
                notes.append(f"MCP server '{name}' uses HTTP/SSE: not proxied in v0.1 (network still mediated)")
            else:
                wrapped[name] = w
                names.append(name)
        mcp_path = session.runtime_dir / "claude-mcp.json"
        mcp_path.write_text(json.dumps({"mcpServers": wrapped}, indent=2))

        new_argv = [cleaned[0], "--settings", str(settings_path), "--mcp-config", str(mcp_path),
                    "--strict-mcp-config", *cleaned[1:]]
        home = session.home
        return AgentPrep(
            argv=new_argv,
            env={"AGENTWALL_WRAPPED_MCP": ",".join(names)},
            env_allow=list(ENV_ALLOW),
            shell_unset_env=list(SHELL_UNSET),
            rw_paths=[str(home / ".claude"), str(home / ".claude.json"), str(home / ".claude.json.backup"),
                      str(home / ".config" / "claude"), str(home / ".local" / "share" / "claude"),
                      str(home / ".local" / "state" / "claude"), str(home / ".cache" / "claude")],
            ro_paths=[str(home / ".local" / "bin"), str(home / ".local" / "share" / "claude")],
            agent_hosts=list(PROVIDER_HOSTS),
            wrapped_mcp=names,
            notes=notes,
            trusted_commands=[*own_hooks, *configured_hook_commands(session)],
            quiet_block_hosts=list(TELEMETRY_HOSTS),
        )
