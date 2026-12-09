"""jcode adapter (multi-provider terminal coding agent).

jcode has a client/daemon design (``jcode serve``; socket in ``$JCODE_RUNTIME_DIR``,
``$XDG_RUNTIME_DIR`` or ``/tmp``). Inside the sandbox both of those are private, so a
wrapped jcode always starts its own daemon *inside* the sandbox and can never hand
tool execution to a daemon running on the host.

* ``~/.jcode`` (sessions, auth, sqlite state) stays writable.
* ``JCODE_*`` credentials reach jcode but are stripped from every tool shell.
* Model routers from ``JCODE_API_BASE`` and ``base_url`` entries in
  ``~/.jcode/config.toml`` are allowlisted; local routers (e.g. omniroute on
  ``localhost:20128``) are bridged into the sandbox as opted-in local ports.
* Self-update is disabled inside the session (``JCODE_NO_AUTO_UPDATE=1``).
* MCP servers from ``~/.jcode/mcp.json`` run inside the sandbox and behind the
  egress proxy, but are not individually proxied (jcode has no per-session MCP
  config override); wrap them with ``agentwall mcp wrap`` in mcp.json for
  per-call policy and pinning.
"""

from __future__ import annotations

import os
import tomllib
import urllib.parse
from pathlib import Path

from agentwall.wrappers.adapters.base import AgentAdapter, AgentPrep, SessionInfo

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
SECRET_ENV = ["JCODE_API_KEY", "JCODE_ANTHROPIC_AUTH", "JCODE_CLAUDE_AUTH_CODE", "JCODE_BING_API_KEY",
              "JCODE_DISCORD_BOT_TOKEN"]


def _base_urls(jhome: Path) -> list[str]:
    urls = [os.environ.get("JCODE_API_BASE") or ""]
    try:
        cfg = tomllib.loads((jhome / "config.toml").read_text())
    except (OSError, ValueError):
        cfg = {}

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("base_url", "api_base", "endpoint") and isinstance(v, str):
                    urls.append(v)
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(cfg.get("providers") or {})
    return [u for u in urls if u]


def endpoints(jhome: Path) -> tuple[list[str], list[str]]:
    """(remote hosts, local host:port) for jcode's model routers."""
    hosts: list[str] = []
    local: list[str] = []
    for u in _base_urls(jhome):
        p = urllib.parse.urlsplit(u if "://" in u else f"http://{u}")
        if not p.hostname:
            continue
        if p.hostname in LOCAL_HOSTS:
            port = p.port or (443 if p.scheme == "https" else 80)
            if f"localhost:{port}" not in local:
                local.append(f"localhost:{port}")
        elif p.hostname not in hosts:
            hosts.append(p.hostname)
    return hosts, local


class JcodeAdapter(AgentAdapter):
    name = "jcode"
    binaries = ("jcode", "jcode-linux-x86_64.bin", "jcode-linux-aarch64.bin", "jcode-macos-aarch64.bin")

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        home = session.home
        jhome = Path(os.environ.get("JCODE_HOME") or home / ".jcode")
        hosts, local = endpoints(jhome)
        notes = ["jcode daemon runs inside the sandbox (private runtime dir and /tmp)",
                 "MCP servers from ~/.jcode/mcp.json are sandboxed but not individually proxied"]
        if local:
            notes.append(f"local model router(s) bridged: {', '.join(local)}")
        return AgentPrep(
            argv=list(argv),
            env={"JCODE_NO_AUTO_UPDATE": "1"},
            env_allow=["JCODE_*"],
            shell_unset_env=list(SECRET_ENV),
            rw_paths=[str(jhome), str(home / ".config" / "jcode"), str(home / ".cache" / "jcode"),
                      str(home / ".local" / "share" / "jcode")],
            ro_paths=[str(home / ".local" / "bin")],
            agent_hosts=hosts,
            local_endpoints=local,
            quiet_block_hosts=["telemetry.jcode.sh"],
            notes=notes,
        )
