"""Session taint tracking (OPT-01).

Sources are labelled by *where content comes from*, not by whether an
injection was detected (polite, well-crafted injections evade detectors):

* TRUSTED: the user's prompt, local repo files (``Read``), the agent's own
  model API, output of local commands.
* UNTRUSTED: MCP tool results (unless the server is listed in
  ``taint.trusted_mcp``), web fetches, output of network-facing commands,
  plain-HTTP responses from non-trusted hosts — and *any* content in which the
  injection detector fired.

Once untrusted content enters the agent's context the session is TAINTED.
While tainted, privileged actions that would otherwise be auto-allowed are
escalated to a prompt (or blocked with ``taint.action: block``):

* shell commands that are not read-only,
* outbound requests that write (non-GET/HEAD, or carry a body),
* writes to build/config/startup files (``taint.sensitive_writes``),
* MCP tool calls that act (names not starting with read/get/list/…).

Taint never relaxes a decision; it is cleared only by ``agentwall taint clear``
and approvals at session scope keep working as usual.
"""

from __future__ import annotations

import fnmatch
import os
import time
from dataclasses import dataclass, field
from typing import Any

from agentwall.policy.models import Action, ActionType, Decision, RiskLevel, TaintState, Verdict
from agentwall.snapshots.classify import is_read_only

READ_ONLY_TOOL_PREFIXES = ("read", "get", "list", "search", "fetch", "find", "query", "describe", "show", "view",
                           "lookup", "count", "check", "inspect", "status")
UNTRUSTED_CLAUDE_TOOLS = ("WebFetch", "WebSearch")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "CONNECT")


@dataclass
class TaintSource:
    actor: str
    channel: str
    reason: str
    ts: float = field(default_factory=time.time)
    excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"actor": self.actor, "channel": self.channel, "reason": self.reason, "ts": self.ts,
                "excerpt": self.excerpt}


class TaintTracker:
    def __init__(self, config, agent_hosts: list[str] | None = None, agent_local: list[str] | None = None,
                 workspace: str | None = None):
        self.cfg = config
        self.tcfg = config.taint
        self.agent_hosts = list(agent_hosts or [])
        self.agent_local = list(agent_local or [])
        self.workspace = workspace
        self.state = TaintState.CLEAN
        self.sources: list[TaintSource] = []

    @property
    def tainted(self) -> bool:
        return self.state == TaintState.TAINTED

    # --------------------------------------------------------------- sources
    def untrusted_reason(self, actor: str, channel: str, meta: dict[str, Any] | None,
                         findings: list[dict[str, Any]] | None = None) -> str | None:
        """Why content arriving on ``channel`` is untrusted (None when trusted)."""
        meta = meta or {}
        if any(str(f.get("rule_id", "")).startswith("injection.") for f in findings or []):
            return "content flagged as possible prompt injection"
        if actor.startswith("mcp:"):
            server = actor[4:]
            if server not in self.tcfg.trusted_mcp:
                return f"output of MCP server '{server}'"
            return None
        if channel.startswith("claude:"):
            tool = channel.split(":", 1)[1]
            if tool in UNTRUSTED_CLAUDE_TOOLS:
                return f"web content ({tool})"
            if tool.startswith("mcp__"):
                server = tool.split("__")[1] if tool.count("__") >= 2 else tool
                return None if server in self.tcfg.trusted_mcp else f"output of MCP server '{server}'"
            if tool == "Bash":
                from agentwall.guards.secrets import NET_TOOLS

                cmd = str(meta.get("command") or "")
                if cmd and NET_TOOLS.search(cmd):
                    return "output of a network command"
            return None
        if channel.startswith("http:"):
            from agentwall.guards.network import domain_matches, is_agent_endpoint, parse_target

            url = channel[5:]
            if is_agent_endpoint(url, self.agent_hosts, self.agent_local):
                return None
            _, host, _ = parse_target(url)
            if host and self.tcfg.trusted_hosts and domain_matches(host, self.tcfg.trusted_hosts):
                return None
            return f"web response from {host or url}"
        return None

    def observe(self, actor: str, channel: str, content: str, meta: dict[str, Any] | None = None,
                findings: list[dict[str, Any]] | None = None) -> TaintSource | None:
        """Record inbound content; returns the source if it *newly* tainted the session."""
        if not self.tcfg.enabled or not content:
            return None
        reason = self.untrusted_reason(actor, channel, meta, findings)
        if reason is None:
            return None
        src = TaintSource(actor, channel, reason, excerpt=content[:160].replace("\n", " "))
        self.sources.append(src)
        del self.sources[:-20]
        if self.state == TaintState.TAINTED:
            return None
        self.state = TaintState.TAINTED
        return src

    def clear(self) -> None:
        self.state = TaintState.CLEAN
        self.sources.clear()

    # ------------------------------------------------------------ escalation
    def privileged(self, action: Action) -> str | None:
        """Describe why ``action`` is privileged (None when it is not)."""
        meta = action.meta
        t = action.action_type
        if meta.get("protocol_only") or meta.get("pinning") or meta.get("inbound"):
            return None
        if t == ActionType.SHELL:
            if int(meta.get("depth") or 0) > 0:
                return None  # nested shell of an already-decided command
            if meta.get("hook_covered"):
                return None  # the agent's hook already decided this tool call
            return None if is_read_only(action.target) else "runs a command that can change files or state"
        if t == ActionType.NETWORK:
            from agentwall.guards.network import is_agent_endpoint

            if is_agent_endpoint(action.target, self.agent_hosts, self.agent_local):
                return None
            method = str(meta.get("method") or ("POST" if action.payload else "GET")).upper()
            if method not in SAFE_METHODS or action.payload:
                return f"sends data out ({method} request)"
            return None
        if t == ActionType.FILE_WRITE:
            rel = action.target
            if self.workspace and os.path.isabs(rel) and rel.startswith(self.workspace.rstrip("/") + "/"):
                rel = rel[len(self.workspace.rstrip("/")) + 1:]
            base = os.path.basename(rel)
            for pat in self.tcfg.sensitive_writes:
                if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(base, pat) or fnmatch.fnmatch(rel, f"*/{pat}"):
                    return f"edits a build/config file ({base})"
            return None
        if t == ActionType.MCP_CALL:
            if action.target.lower().startswith(READ_ONLY_TOOL_PREFIXES):
                return None
            return f"calls MCP tool '{action.target}' that can act on your behalf"
        return None

    def escalate(self, action: Action, verdict: Verdict, enforce: bool) -> bool:
        """Raise an auto-allowed privileged action while tainted. Mutates ``verdict``; True if escalated."""
        if not (self.tcfg.enabled and self.tainted):
            return False
        base = verdict.would_be  # pre audit-mode downgrade
        if base != Decision.AUTO_ALLOW:
            return False
        why = self.privileged(action)
        if not why:
            return False
        src = self.sources[0] if self.sources else None
        origin = f" after reading {src.reason}" if src else ""
        new = Decision.AUTO_BLOCK if self.tcfg.action == "block" else Decision.PROMPT_HUMAN
        verdict.would_be = new
        if enforce:
            verdict.decision = new
        verdict.rule_id = "taint.escalate"
        verdict.risk_level = RiskLevel.HIGH if new == Decision.AUTO_BLOCK else RiskLevel.MEDIUM
        hint = ""
        if src and src.actor.startswith("mcp:"):
            hint = f" (If '{src.actor[4:]}' only returns trusted data, list it under taint.trusted_mcp.)"
        verdict.reason = (f"The session is tainted{origin}; this action {why}, so it needs your approval "
                          f"in case the untrusted content is steering the agent.{hint}")
        verdict.details["taint"] = {"sources": [s.to_dict() for s in self.sources[:3]], "privileged": why}
        return True
