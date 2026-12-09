"""MCP tool pinning (rug-pull protection).

Every ``tools/list`` response is compared against a lockfile
(``.agentwall/mcp.lock.json`` in the workspace) that stores, per server, a
sha256 of the canonical JSON of each tool's ``{name, description,
inputSchema}``.

* New tool: scanned for injection. Clean → pinned automatically
  (``first_use: auto``); suspicious or ``first_use: prompt`` → human approval.
* Changed tool: ``on_change: block`` → hidden + calls blocked;
  ``on_change: prompt`` → mandatory re-approval showing a unified diff.
* A tool that is not approved is filtered out of ``tools/list`` and any
  ``tools/call`` to it is answered with an error.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from agentwall.guards.injection import scan
from agentwall.policy.models import Action, ActionType, Decision, RiskLevel, Verdict

LOCK_VERSION = 1


def canonical(tool: dict[str, Any]) -> dict[str, Any]:
    return {"name": tool.get("name"), "description": tool.get("description") or "",
            "inputSchema": tool.get("inputSchema") or {}}


def tool_hash(tool: dict[str, Any]) -> str:
    blob = json.dumps(canonical(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


def server_key(server: str, command: list[str]) -> str:
    h = hashlib.sha256(json.dumps([str(c) for c in command]).encode()).hexdigest()[:12]
    return f"{server}@{h}"


def tool_diff(old: dict[str, Any] | None, new: dict[str, Any]) -> str:
    a = json.dumps(canonical(old), indent=2, sort_keys=True, ensure_ascii=False).splitlines() if old else []
    b = json.dumps(canonical(new), indent=2, sort_keys=True, ensure_ascii=False).splitlines()
    return "\n".join(difflib.unified_diff(a, b, "pinned", "current", lineterm=""))


class Lockfile:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict[str, Any] = {"version": LOCK_VERSION, "servers": {}}
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text())
            if isinstance(data, dict) and isinstance(data.get("servers"), dict):
                self.data = data
        except (OSError, ValueError):
            pass

    def server(self, key: str) -> dict[str, Any]:
        return self.data["servers"].setdefault(key, {"tools": {}})

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        os.replace(tmp, self.path)


def make_tools_hook(config, workspace: Path):
    mcfg = config.mcp
    lock = Lockfile(Path(workspace) / mcfg.lockfile)
    mutex = asyncio.Lock()

    async def hook(core, server: str, command: list[str], tools: list[dict[str, Any]]) -> dict[str, Any]:
        if not mcfg.pinning:
            return {"ok": True, "allowed": [t.get("name") for t in tools], "blocked": {}}
        async with mutex:
            return await _check(core, server, command, tools)

    async def _check(core, server, command, tools) -> dict[str, Any]:
        lock.load()  # another session (or the user) may have updated it
        key = server_key(server, command)
        entry = lock.server(key)
        entry.setdefault("server", server)
        entry["command"] = [str(c) for c in command]
        pinned: dict[str, Any] = entry["tools"]
        blocked: dict[str, str] = {}
        blocked_rules: dict[str, str] = {}
        allowed: list[str] = []
        dirty = False
        auto_pinned: list[str] = []
        actor = f"mcp:{server}"
        for tool in tools:
            if not isinstance(tool, dict) or not tool.get("name"):
                continue
            name = str(tool["name"])
            h = tool_hash(tool)
            old = pinned.get(name)
            if old and old.get("hash") == h:
                allowed.append(name)
                continue
            text = f"{tool.get('description') or ''}\n{json.dumps(tool.get('inputSchema') or {}, ensure_ascii=False)}"
            score, findings = scan(text)
            suspicious = score >= config.injection.threshold
            if old is None:
                if mcfg.first_use == "prompt" or suspicious:
                    rule = "mcp.tool_suspicious" if suspicious else "mcp.first_use"
                    reason = (f"New MCP tool '{server}/{name}' has a description that looks like prompt injection "
                              f"({', '.join(f.rule_id for f in findings)})." if suspicious else
                              f"New MCP tool '{server}/{name}' has not been approved for this workspace yet.")
                    risk = RiskLevel.HIGH if suspicious else RiskLevel.MEDIUM
                    ok = await _decide(core, actor, name, tool, None, Decision.PROMPT_HUMAN, rule, reason, risk,
                                       findings)
                else:
                    ok = True
                    auto_pinned.append(name)
            else:
                diff = tool_diff(old.get("tool"), tool)
                reason = (f"MCP tool '{server}/{name}' changed since it was approved (possible rug pull): its "
                          f"definition no longer matches the pinned hash.")
                decision = Decision.AUTO_BLOCK if mcfg.on_change == "block" else Decision.PROMPT_HUMAN
                ok = await _decide(core, actor, name, tool, diff, decision, "mcp.rug_pull", reason,
                                   RiskLevel.CRITICAL if suspicious else RiskLevel.HIGH, findings,
                                   extra={"old_hash": old.get("hash"), "new_hash": h})
                if ok and not core.config.enforce:
                    allowed.append(name)  # audit: observe only, keep the original pin
                    continue
            if ok:
                pinned[name] = {"hash": h, "tool": canonical(tool), "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                dirty = True
                allowed.append(name)
            else:
                blocked[name] = (f"MCP tool '{server}/{name}' is not approved"
                                 + (" (its definition changed since pinning)" if old else "") + ".")
                blocked_rules[name] = "mcp.rug_pull" if old else "mcp.tool_not_approved"
        if auto_pinned:  # one summary event per tools/list, not one per tool
            _log(core, actor, "*", Decision.AUTO_ALLOW, "mcp.pin_new",
                 f"Pinned {len(auto_pinned)} new MCP tool(s) from '{server}' (clean descriptions).", RiskLevel.LOW,
                 {"tools": auto_pinned[:500], "count": len(auto_pinned), "lockfile": str(lock.path)})
        if dirty:
            try:
                lock.save()
            except OSError as exc:
                core.lifecycle("mcp_lock_error", reason=f"could not write {lock.path}: {exc}", actor=actor)
        return {"ok": True, "allowed": allowed, "blocked": blocked, "blocked_rules": blocked_rules}

    async def _decide(core, actor, name, tool, diff, decision, rule, reason, risk, findings, extra=None) -> bool:
        action = Action(actor=actor, action_type=ActionType.MCP_CALL, target=f"tools/list:{name}",
                        payload={"diff": diff} if diff else {"tool": canonical(tool)},
                        meta={"server": actor[4:], "pinning": True})
        enforce = core.config.enforce
        effective = decision if enforce else Decision.AUTO_ALLOW
        details: dict[str, Any] = dict(extra or {})
        if diff:
            details["diff"] = diff
        if findings:
            details["injection"] = [f.to_dict() for f in findings]
        verdict = Verdict(effective, rule, risk, reason, decision, details=details)
        resolution = None
        if effective == Decision.PROMPT_HUMAN:
            resolution = await core.router.resolve(action, verdict)
            ok = resolution.allow
        else:
            ok = effective == Decision.AUTO_ALLOW
        core.writer.log(core._event(action, verdict, resolution, None, 0.0))
        if effective == Decision.AUTO_BLOCK or (resolution and not resolution.allow):
            core.stats.blocked += 1
        if effective == Decision.PROMPT_HUMAN:
            core.stats.prompted += 1
        return ok

    def _log(core, actor, name, decision, rule, reason, risk, details) -> None:
        action = Action(actor=actor, action_type=ActionType.MCP_CALL,
                        target="tools/list:pinned" if name == "*" else f"tools/list:{name}",
                        meta={"server": actor[4:], "pinning": True})
        core.writer.log(core._event(action, Verdict(decision, rule, risk, reason, decision, details=details),
                                    None, None, 0.0))

    return hook
