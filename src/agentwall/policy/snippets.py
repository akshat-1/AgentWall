"""Turn an audit event (typically one you approved at a prompt) into an ``.agentwall.yaml`` snippet.

Every suggestion uses ``key+:`` (append) so it composes with the preset instead of replacing its
defaults, and says what it loosens. Some decisions intentionally have no snippet (credential
broker, telemetry, metadata endpoints, rug pulls): the dashboard explains why instead.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlsplit

from agentwall.policy.schema import DEFAULT_PROTECTED_WRITE


def _yaml_str(s: str) -> str:
    import json

    return json.dumps(s)  # JSON strings are valid YAML scalars and always safely quoted


def _block(section: str, key: str, values: list[str] | None = None, scalar: Any = None) -> str:
    if values is not None:
        return f"{section}:\n  {key}+:\n" + "".join(f"    - {_yaml_str(v)}\n" for v in values)
    return f"{section}:\n  {key}: {scalar}\n"


def _host(target: str) -> tuple[str | None, int | None]:
    t = target if "://" in target else "//" + target
    try:
        u = urlsplit(t)
        return u.hostname, u.port
    except ValueError:
        return None, None


def _rel(path: str, workspace: str | None) -> str:
    if workspace and os.path.isabs(path):
        try:
            rel = os.path.relpath(path, workspace)
            if not rel.startswith(".."):
                return rel
        except ValueError:
            pass
    return path


def _home(path: str) -> str:
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path == home or path.startswith(home + "/") else path


def suggest(ev: dict[str, Any], workspace: str | None = None) -> list[dict[str, str]]:
    """Suggestions for one event: ``[{"title", "yaml", "note"}]`` (``yaml`` may be empty: explanation only)."""
    rule = str(ev.get("rule_id") or "")
    target = str(ev.get("target") or "")
    detail = ev.get("detail") or {}
    guard = detail.get("guard") or {}
    path = str(guard.get("path") or (target if ev.get("action_type") in ("file_read", "file_write") else ""))
    out: list[dict[str, str]] = []

    def add(title: str, yaml: str, note: str = "") -> None:
        out.append({"title": title, "yaml": yaml, "note": note})

    if rule == "network.unlisted":
        host, _ = _host(target)
        if host:
            add(f"Allow {host}", _block("network", "allow_domains", [host]),
                "The agent may reach this host without asking. Use *.example.com for a whole domain.")
    elif rule in ("ssrf.localhost_admin", "ssrf.private_address", "ssrf.dns_private", "network.local_optin"):
        host, port = _host(target)
        if host and port:
            add(f"Allow local service {host}:{port}", _block("network", "allow_local", [f"{host}:{port}"]),
                "Only for dev servers you run yourself; never for admin interfaces or databases with data.")
    elif rule.startswith("ssrf.metadata") or rule == "ssrf.gcp_metadata":
        add("No snippet", "", "Cloud metadata endpoints hand out credentials; AgentWall never allowlists them.")
    elif rule == "fs.protected_write":
        rel = _rel(path, workspace)
        roots = [p for p in DEFAULT_PROTECTED_WRITE if rel == p or rel.startswith(p + "/")]
        if roots:
            keep = [p for p in DEFAULT_PROTECTED_WRITE if p not in roots]
            yaml = "filesystem:\n  protected_write:\n" + "".join(f"    - {_yaml_str(p)}\n" for p in keep)
            note = (f"Stops protecting {roots[0]}. Code there can run automatically (hooks, CI) — prefer approving "
                    "at the prompt when you need it.")
            if roots[0] == ".git/config":
                note = ("Ordinary .git/config edits already work in balanced (monitor-only); this also allows "
                        "command-running keys such as core.fsmonitor.")
            add(f"Stop protecting {roots[0]}", yaml, note)
    elif rule == "fs.outside_workspace_write" and path:
        d = _home(os.path.dirname(path.rstrip("/")) or path)
        add(f"Allow writes under {d}", _block("filesystem", "write_allow", [d]),
            "Also add it to sandbox.extra_rw if the OS sandbox must allow it too.")
    elif rule == "fs.outside_workspace_read" and path:
        d = _home(os.path.dirname(path.rstrip("/")) or path)
        add(f"Allow reads under {d}", _block("filesystem", "read_allow", [d]))
    elif rule in ("fs.read_deny", "fs.write_deny") and path:
        add(f"Expose {_home(path)}", _block("filesystem", "read_allow", [_home(path)]),
            "This is a credential location. If the agent needs a token from it, use `agentwall secrets add` "
            "(the credential broker) instead: the agent then never sees the real value.")
    elif rule == "fs.env_file" and path:
        add(f"Allow {os.path.basename(path)}", _block("filesystem", "env_file_allow", [os.path.basename(path)]),
            "Only if this file holds no real secrets (e.g. .env.test with dummy values).")
    elif rule == "taint.escalate":
        srcs = ((guard.get("taint") or {}).get("sources") or [])
        for s in srcs[:2]:
            actor, channel = str(s.get("actor") or ""), str(s.get("channel") or "")
            if actor.startswith("mcp:"):
                add(f"Trust MCP server {actor[4:]}", _block("taint", "trusted_mcp", [actor[4:]]),
                    "Its output will no longer mark the session as tainted.")
            elif channel.startswith("http:"):
                host, _ = _host(channel[5:])
                if host:
                    add(f"Trust responses from {host}", _block("taint", "trusted_hosts", [host]),
                        "Only for hosts whose content you control.")
        if not out:
            add("No snippet", "", "The session read untrusted content earlier; approve per action, or clear "
                                  "taint with `agentwall taint clear` once you have checked what the agent read.")
    elif rule == "mcp.call_policy":
        add("Allow MCP tool calls", _block("mcp", "call_action", scalar="allow"))
    elif rule in ("mcp.tool_not_approved", "mcp.first_use"):
        add("No snippet", "", "Approve the tool at the prompt once; it is then pinned in .agentwall/mcp.lock.json "
                              "(commit that file to share the approval with your team).")
    elif rule.startswith("mcp.rug") or rule in ("mcp.tool_suspicious", "mcp.new_tool_injection"):
        add("No snippet", "", "A tool changed after approval or looks malicious. Review the diff; to accept the "
                              "new version, delete its entry from .agentwall/mcp.lock.json and approve again.")
    elif rule == "shell.mutation":
        add("Let mutating commands run without a prompt", _block("shell", "mutation_action", scalar="allow"),
            "Weakens strict mode; snapshots still let you undo.")
    elif rule.startswith("breaker."):
        key = {"breaker.repeat_failure": ("repeat_failures", 10), "breaker.request_burst": ("burst_requests", 200),
               "breaker.shell_storm": ("shell_rate", 400), "breaker.process_count": ("max_processes", 1000)}.get(rule)
        if key:
            add(f"Raise breakers.{key[0]}", _block("breakers", key[0], scalar=key[1]))
    elif rule.startswith("secrets.") and rule != "secrets.redacted":
        add("If this is a false positive", 'secrets:\n  allow_values+:\n    - "<the exact non-secret value>"\n',
            "Paste the value yourself; AgentWall never copies a suspected secret into a snippet.")
    elif rule.startswith("broker."):
        add("No snippet", "", "Brokered credentials only go to the hosts they were stored for "
                              "(`agentwall secrets add … --host`).")
    elif rule == "network.agent_telemetry":
        add("No snippet", "", "Agent telemetry and error reporting are blocked so prompts and code don't leave "
                              "your machine.")
    return out
