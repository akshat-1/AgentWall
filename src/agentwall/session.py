"""SessionCore: evaluate → approve → snapshot → audit, shared by every interception point.

The supervisor exposes it over the control socket; ``agentwall mcp wrap`` in
standalone mode uses it in-process.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from agentwall.approvals.router import ApprovalRouter, Prompter, Resolution
from agentwall.audit.schema import AuditEvent
from agentwall.audit.store import AuditWriter
from agentwall.policy.engine import EvalContext, PolicyEngine
from agentwall.policy.loader import LoadedPolicy
from agentwall.policy.models import Action, ActionType, Decision, RiskLevel, TaintState, Verdict


@dataclass
class SessionStats:
    events: int = 0
    blocked: int = 0
    prompted: int = 0
    eval_ms: list[float] = field(default_factory=list)


class SessionCore:
    def __init__(
        self,
        session_id: str,
        policy: LoadedPolicy,
        ctx: EvalContext,
        writer: AuditWriter,
        prompter: Prompter | None = None,
        snapshots: Any = None,
        shell_unset_env: list[str] | None = None,
        engine: PolicyEngine | None = None,
    ):
        self.session_id = session_id
        self.policy = policy
        self.ctx = ctx
        self.engine = engine or PolicyEngine(ctx)
        self.writer = writer
        self.router = ApprovalRouter(policy.config, prompter)
        self.snapshots = snapshots
        self._bg: set[asyncio.Task] = set()
        self.trusted_commands: set[str] = set()
        self.agent_launchers: set[str] = set()  # the agent's own entry script(s): keep its credentials
        self.shell_unset_env = list(shell_unset_env or [])
        from agentwall.intelligence.breakers import CircuitBreakers
        from agentwall.intelligence.intent import IntentGuard
        from agentwall.intelligence.taint import TaintTracker

        self.taint_tracker = TaintTracker(policy.config, ctx.agent_hosts, getattr(ctx, "agent_local", []),
                                          str(ctx.workspace))
        self.breakers = CircuitBreakers(policy.config, ctx.agent_hosts, getattr(ctx, "agent_local", []))
        self.intent = IntentGuard(policy.config)
        self.on_trip = None  # async (Trip) -> bool: set by the supervisor (pause + ask, or halt)
        self._trip_lock = asyncio.Lock()
        self._hook_shells: dict[str, float] = {}
        self.agent_pids: set[int] = set()
        self.tamper: Any = None  # ProtectedMonitor when the sandbox cannot make protected paths read-only  # extra pids belonging to the agent (registered MCP servers …)  # tool_use_id -> allowed at (agent hook decided a shell tool call)
        self.stats = SessionStats()
        self._grants: set[str] = set()
        self._pending: dict[str, dict[str, Any]] = {}  # event_id -> {"action", "pre_snapshot", ...}
        self._tool_use: dict[str, str] = {}  # agent tool_use_id -> event_id (hook pre/post pairing)
        self.inbound_hooks: list[Any] = []  # callables(content, actor, channel) -> (content, findings, decision)
        self.mcp_tools_hook: Any = None

    @property
    def config(self):
        return self.policy.config

    @property
    def taint(self) -> TaintState:
        return self.taint_tracker.state

    # ------------------------------------------------------------- evaluate
    async def evaluate(self, action: Action) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.tamper is not None and not action.meta.get("protocol_only"):
            self.check_tamper("before " + action.action_type.value)
        tuid = action.meta.get("tool_use_id")
        if action.action_type == ActionType.SHELL and not tuid and not int(action.meta.get("depth") or 0):
            now = time.monotonic()
            for k in [k for k, t in self._hook_shells.items() if now - t > 600]:
                del self._hook_shells[k]
            if any(now - t < 30 for t in self._hook_shells.values()):
                action.meta["hook_covered"] = True  # the agent's own hook already decided this tool call
        verdict = self.engine.evaluate(action)
        self.taint_tracker.escalate(action, verdict, self.config.enforce)
        trip = self.breakers.on_evaluate(action)
        if trip is not None and not await self._handle_trip(trip):
            verdict = Verdict(Decision.AUTO_BLOCK, trip.rule_id, RiskLevel.HIGH, trip.summary, Decision.AUTO_BLOCK,
                              latency_ms=verdict.latency_ms, details={"breaker": trip.detail})
        resolution: Resolution | None = None
        grant_in = action.meta.get("grant")

        if verdict.decision == Decision.PROMPT_HUMAN and self._interactive():
            await self._intent_note(action, verdict)
        if verdict.decision == Decision.PROMPT_HUMAN:
            if action.action_type == ActionType.SHELL and grant_in and grant_in in self._grants:
                resolution = Resolution(True, "parent_grant")
            else:
                resolution = await self.router.resolve(action, verdict)
            allow = resolution.allow
            if allow and self.tamper is not None and verdict.rule_id == "fs.protected_write":
                p = str(verdict.details.get("path") or "")
                if p:  # the user said yes: the monitor must not undo it
                    self.tamper.approve(os.path.join(action.cwd or str(self.ctx.workspace), p))
        else:
            allow = verdict.decision == Decision.AUTO_ALLOW

        snapshot_ref = None
        trusted = action.action_type == ActionType.SHELL and action.target in self.trusted_commands
        if trusted:
            verdict.details["trusted_command"] = True
        if allow and self.snapshots is not None and not trusted:
            try:
                snapshot_ref = await self.snapshots.before(action, self.session_id)
            except Exception as exc:  # snapshots must never break the agent
                verdict.details["snapshot_error"] = str(exc)

        event = self._event(action, verdict, resolution, snapshot_ref, (time.perf_counter() - t0) * 1000.0)
        self.writer.log(event)
        if verdict.decision == Decision.AUTO_BLOCK or (resolution and not resolution.allow):
            self.stats.blocked += 1
        if verdict.decision == Decision.PROMPT_HUMAN:
            self.stats.prompted += 1

        resp: dict[str, Any] = {
            "ok": True,
            "allow": allow,
            "event_id": event.event_id,
            "decision": verdict.decision.value,
            "would_be": verdict.would_be.value,
            "rule_id": verdict.rule_id,
            "risk_level": verdict.risk_level.value,
            "reason": verdict.reason,
            "resolution": resolution.how if resolution else None,
            "snapshot_ref": snapshot_ref,
        }
        if allow and action.action_type == ActionType.SHELL:
            resp["unset_env"] = [] if self._is_agent_launcher(action) else self.shell_unset_env
            if resolution and resolution.how in ("allow_once", "allow_session", "parent_grant"):
                token = grant_in if resolution.how == "parent_grant" else secrets.token_hex(12)
                self._grants.add(token)
                resp["grant"] = token
        if allow:
            self._pending[event.event_id] = {"action": action, "snapshot_ref": snapshot_ref, "t": time.time()}
            if tuid:
                self._tool_use[str(tuid)] = event.event_id
                if action.action_type == ActionType.SHELL:
                    self._hook_shells[str(tuid)] = time.monotonic()
        return resp

    def _is_agent_launcher(self, action: Action) -> bool:
        """``#!/bin/sh`` agent entry points (e.g. jcode's launcher) run through the shim but *are* the agent."""
        if not self.agent_launchers or action.meta.get("mode") != "script" or int(action.meta.get("depth") or 0):
            return False
        argv = action.meta.get("argv") or []
        script = next((a for a in argv[1:] if not str(a).startswith("-")), None)
        return bool(script) and (script in self.agent_launchers or os.path.realpath(script) in self.agent_launchers)

    async def complete(self, event_id: str | None, exit_code: int | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.tamper is not None:
            self.check_tamper("after command")
        if not event_id:
            return {"ok": True}
        pending = self._pending.pop(event_id, None)
        detail: dict[str, Any] = {"exit_code": exit_code}
        if extra:
            detail.update(extra)
        if pending is not None:
            detail["duration_ms"] = round((time.time() - pending["t"]) * 1000.0, 1)
            act: Action = pending["action"]
            if act.meta.get("tool_use_id"):
                self._hook_shells.pop(str(act.meta["tool_use_id"]), None)
            trip = self.breakers.on_complete(act, exit_code)
            if trip is not None:  # decide off the shell's critical path
                task = asyncio.get_running_loop().create_task(self._handle_trip(trip))
                self._bg.add(task)
                task.add_done_callback(self._bg.discard)
            if self.snapshots is not None and pending.get("snapshot_ref"):
                # Post-step snapshot runs in the background so the shell can exit now; the snapshot
                # lock still orders it before the next pre-step snapshot.
                task = asyncio.get_running_loop().create_task(
                    self._post_snapshot(event_id, pending["snapshot_ref"], pending["action"]))
                self._bg.add(task)
                task.add_done_callback(self._bg.discard)
        self.writer.update(event_id, detail=detail)
        return {"ok": True}

    # ----------------------------------------------------- taint / intent / breakers
    def _interactive(self) -> bool:
        p = self.router.prompter
        return p is not None and p.available()

    async def _intent_note(self, action: Action, verdict: Verdict) -> None:
        if not (self.taint_tracker.tainted or verdict.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH,
                                                                     RiskLevel.CRITICAL)):
            return
        try:
            res = await self.intent.check(action)
        except Exception:
            return
        if res:
            verdict.details["intent"] = res
            if res.get("drift"):
                verdict.reason += f" ⚠ Possible drift from your task: {res.get('reason')}"

    async def _handle_trip(self, trip) -> bool:
        """Record a circuit-breaker trip; returns True if execution may continue."""
        enforce = self.config.enforce
        self.writer.log(AuditEvent(
            session_id=self.session_id, actor="agentwall", action_type="session", target=trip.rule_id,
            decision=(Decision.PROMPT_HUMAN if enforce else Decision.AUTO_ALLOW).value, rule_id=trip.rule_id,
            taint_state=self.taint.value, risk_level="high", reason=trip.summary,
            would_be=Decision.PROMPT_HUMAN.value, detail=trip.detail,
        ))
        if not enforce:
            return True
        if self.on_trip is None:
            return False
        async with self._trip_lock:
            try:
                return bool(await self.on_trip(trip))
            except Exception:
                return self.config.fail_mode == "open"

    def peer_is_user(self, pid: int | None) -> bool:
        """Privileged control ops come only from the user's terminal, never from the agent's process tree."""
        if pid is None:
            return False
        from agentwall.wrappers import procs

        try:
            return pid not in set(procs.descendants(os.getpid())) and pid not in self.agent_pids
        except Exception:
            return False

    def taint_op(self, msg: dict[str, Any]) -> dict[str, Any]:
        if msg.get("action") == "clear":
            was = self.taint_tracker.tainted
            self.taint_tracker.clear()
            if was:
                self.lifecycle("taint_cleared", reason="Taint cleared by the user.")
        return {"ok": True, "state": self.taint.value,
                "sources": [s.to_dict() for s in self.taint_tracker.sources[:10]]}

    async def _post_snapshot(self, event_id: str, ref: str, action: Action | None = None) -> None:
        try:
            await self.snapshots.after(ref, self.session_id, action)
        except Exception as exc:
            self.writer.update(event_id, detail={"snapshot_error": str(exc)})

    async def drain(self, timeout: float = 30.0) -> None:
        """Wait for background work (post-step snapshots) before the session ends."""
        if self._bg:
            await asyncio.wait(set(self._bg), timeout=timeout)

    # -------------------------------------------------------------- inbound
    async def inbound(self, content: str, actor: str, channel: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        """Inspect content flowing *into* the agent context (tool outputs, MCP results, web pages)."""
        findings: list[dict[str, Any]] = []
        decision = Decision.AUTO_ALLOW
        rule_id = "inbound.clean"
        reason = "No issues found in inbound content."
        out = content
        t0 = time.perf_counter()
        for hook in self.inbound_hooks:
            try:
                out, hook_findings, hook_decision = hook(out, actor, channel, meta or {})
            except Exception as exc:
                hook_findings = [{"rule_id": "internal.error", "reason": f"inbound hook failed: {exc}"}]
                hook_decision = Decision.AUTO_ALLOW if self.config.fail_mode == "open" else Decision.PROMPT_HUMAN
            findings.extend(hook_findings)
            if hook_decision.severity > decision.severity:
                decision = hook_decision
        src = self.taint_tracker.observe(actor, channel, content, meta, findings)
        if src is not None:
            self.lifecycle("taint", reason=f"Session tainted by {src.reason}; privileged actions now need approval.",
                           detail=src.to_dict(), actor=actor)
        if findings:
            rule_id = findings[0].get("rule_id", "inbound.flagged")
            reason = findings[0].get("reason", "Inbound content was flagged.")
        latency = (time.perf_counter() - t0) * 1000.0
        if not self.config.enforce:
            effective = Decision.AUTO_ALLOW
            out_effective = content
        else:
            effective = decision
            out_effective = out
        resolution = None
        allow = effective != Decision.AUTO_BLOCK
        if effective == Decision.PROMPT_HUMAN:
            act = Action(actor=actor, action_type=ActionType.MCP_CALL if actor.startswith("mcp:") else ActionType.NETWORK,
                         target=f"inbound:{channel}", payload=content[:2000], meta={"inbound": True})
            v = Verdict(Decision.PROMPT_HUMAN, rule_id, RiskLevel.MEDIUM, reason, Decision.PROMPT_HUMAN)
            resolution = await self.router.resolve(act, v)
            allow = resolution.allow
        if findings:
            ev = AuditEvent(
                session_id=self.session_id, actor=actor,
                action_type=ActionType.MCP_CALL.value if actor.startswith("mcp:") else ActionType.NETWORK.value,
                target=f"inbound:{channel}", decision=effective.value, rule_id=rule_id,
                taint_state=self.taint.value, latency_ms=round(latency, 3), risk_level="medium", reason=reason,
                would_be=decision.value,
                detail={"findings": findings[:20], "channel": channel, "modified": out != content,
                        "resolution": resolution.how if resolution else None},
            )
            self.writer.log(ev)
        return {
            "ok": True,
            "allow": allow,
            "content": out_effective if allow else None,
            "modified": out_effective != content,
            "decision": effective.value,
            "rule_id": rule_id,
            "reason": reason,
            "findings": findings[:20],
        }

    # ---------------------------------------------------------------- MCP tools/list
    async def mcp_tools(self, server: str, command: list[str] | None, tools: list[dict[str, Any]]) -> dict[str, Any]:
        if self.mcp_tools_hook is None:
            return {"ok": True, "allowed": [t.get("name") for t in tools], "blocked": {}}
        if self.tamper is not None:
            self.check_tamper("before MCP pin check")  # never trust a lockfile the agent could have edited
        try:
            return await self.mcp_tools_hook(self, server, command or [], tools)
        finally:
            if self.tamper is not None:  # AgentWall's own lockfile write is not tampering
                self.tamper.refresh(only=self.config.mcp.lockfile)

    def check_tamper(self, trigger: str) -> list[Any]:
        """Detect (and outside audit mode, undo) changes to protected paths the sandbox could not prevent."""
        try:
            changes = self.tamper.check(restore=self.config.enforce)
        except Exception as exc:  # never break the session over the monitor
            changes = []
            self.lifecycle("tamper_monitor_error", reason=str(exc))
        if not changes:
            return []
        enforce = self.config.enforce
        paths_ = ", ".join(c.rel for c in changes[:5]) + (" …" if len(changes) > 5 else "")
        verb = "restored" if enforce and all(c.restored for c in changes) else "detected"
        self.writer.log(AuditEvent(
            session_id=self.session_id, actor="agent", action_type="file_write", target=paths_,
            decision=(Decision.AUTO_BLOCK if enforce else Decision.AUTO_ALLOW).value, rule_id="fs.protected_tamper",
            taint_state=self.taint.value, risk_level="critical", would_be=Decision.AUTO_BLOCK.value,
            reason=(f"Protected path(s) changed behind AgentWall's back ({trigger}): {paths_}. This sandbox cannot "
                    f"make them read-only, so AgentWall {verb} them" + ("; new files were quarantined." if verb ==
                    "restored" else ".") + " If you made this change yourself, re-apply it after the session."),
            detail={"changes": [c.to_dict() for c in changes], "trigger": trigger},
        ))
        if enforce:
            self.stats.blocked += 1
        return changes

    # ------------------------------------------------------------- lifecycle
    def lifecycle(self, target: str, reason: str = "", detail: dict[str, Any] | None = None, actor: str = "agentwall") -> None:
        self.writer.log(
            AuditEvent(
                session_id=self.session_id, actor=actor, action_type="session", target=target,
                decision=Decision.AUTO_ALLOW.value, rule_id=f"session.{target}", taint_state=self.taint.value,
                reason=reason, detail=detail or {},
            )
        )

    def _event(self, action: Action, verdict: Verdict, resolution: Resolution | None,
               snapshot_ref: str | None, total_ms: float) -> AuditEvent:
        detail: dict[str, Any] = {}
        if resolution is not None:
            detail["resolution"] = resolution.how
            if resolution.scope:
                detail["scope"] = resolution.scope
        if verdict.details:
            detail["guard"] = verdict.details
        if len(verdict.findings) > 1:
            detail["findings"] = [
                {"rule_id": f.rule_id, "decision": f.decision.value, "reason": f.reason} for f in verdict.findings
            ]
        if action.cwd:
            detail["cwd"] = action.cwd
        meta = {k: v for k, v in action.meta.items() if k not in ("grant",)}
        if meta:
            detail["meta"] = meta
        if action.payload is not None and self.config.audit.store_payloads:
            p = action.payload if isinstance(action.payload, str) else _json(action.payload)
            limit = self.config.audit.max_payload_chars
            detail["payload"] = p if len(p) <= limit else p[:limit] + "…"
        detail["total_ms"] = round(total_ms, 3)
        self.stats.events += 1
        self.stats.eval_ms.append(verdict.latency_ms)
        return AuditEvent(
            session_id=self.session_id,
            actor=action.actor,
            action_type=action.action_type.value,
            target=action.target,
            decision=verdict.decision.value,
            rule_id=verdict.rule_id,
            taint_state=self.taint.value,
            snapshot_ref=snapshot_ref,
            latency_ms=round(verdict.latency_ms, 3),
            risk_level=verdict.risk_level.value,
            reason=verdict.reason,
            would_be=verdict.would_be.value,
            detail=detail,
        )

    # ----------------------------------------------------------- dispatcher
    async def handle(self, msg: dict[str, Any]) -> dict[str, Any]:
        op = msg.get("op")
        if op == "evaluate":
            return await self.evaluate(Action.from_dict(msg["action"]))
        if op == "complete":
            event_id = msg.get("event_id")
            if not event_id and msg.get("tool_use_id"):
                event_id = self._tool_use.pop(str(msg["tool_use_id"]), None)
            return await self.complete(event_id, msg.get("exit_code"),
                                       {k: v for k, v in msg.items() if k in ("blocked", "result")})
        if op == "inbound":
            return await self.inbound(str(msg.get("content") or ""), str(msg.get("actor") or "agent"),
                                      str(msg.get("channel") or "tool_output"), msg.get("meta"))
        if op == "mcp_tools":
            return await self.mcp_tools(str(msg.get("server")), msg.get("command"), list(msg.get("tools") or []))
        if op == "taint":
            return self.taint_op(msg)
        if op == "goal":
            self.intent.set_goal(str(msg.get("text") or ""), append=bool(msg.get("append")))
            return {"ok": True}
        if op == "ping":
            return {"ok": True, "session_id": self.session_id, "preset": self.config.preset}
        return {"ok": False, "error": f"unknown op {op!r}"}


def _json(obj: Any) -> str:
    import json

    try:
        return json.dumps(obj, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(obj)


def kv_line(resp: dict[str, Any]) -> bytes:
    """Compact reply for the shell shims: allow US event_id US grant US rule_id US reason US unset_env LF."""
    def clean(v: Any) -> str:
        return "" if v is None else str(v).replace("\x1f", " ").replace("\n", " ").replace("\r", " ")

    fields = ["1" if resp.get("allow") else "0", clean(resp.get("event_id")), clean(resp.get("grant")),
              clean(resp.get("rule_id")), clean(resp.get("reason")),
              ",".join(clean(k).replace(",", "") for k in (resp.get("unset_env") or []))]
    return ("\x1f".join(fields) + "\n").encode()


def peer_pid(writer: asyncio.StreamWriter) -> int | None:
    """Host-namespace pid of the connected client (SO_PEERCRED / LOCAL_PEERPID)."""
    import socket
    import struct

    sock = writer.get_extra_info("socket")
    if sock is None:
        return None
    if hasattr(socket, "SO_PEERCRED"):
        try:
            data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            return struct.unpack("3i", data)[0]
        except OSError:
            return None
    try:  # macOS: SOL_LOCAL=0, LOCAL_PEERPID=2
        data = sock.getsockopt(0, 0x002, struct.calcsize("i"))
        return struct.unpack("i", data)[0]
    except OSError:
        return None


async def serve_control(core: SessionCore, sock_path: str, on_register=None) -> asyncio.AbstractServer:
    """Start the AF_UNIX control server (newline-delimited JSON, socket mode 0600)."""
    import json
    import os

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        pid = peer_pid(writer)
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                kv = False
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                    kv = msg.get("reply") == "kv"
                    if msg.get("op") == "taint" and msg.get("action") == "clear" and not core.peer_is_user(pid):
                        resp = {"ok": False, "error": "taint can only be cleared from outside the agent's sandbox",
                                "state": core.taint.value}
                    elif msg.get("op") == "register":
                        if on_register:
                            on_register(msg, pid)
                        resp = {"ok": True}
                    else:
                        resp = await core.handle(msg)
                except Exception as exc:  # never crash the server on a bad client
                    resp = {"ok": False, "allow": core.config.fail_mode == "open", "error": str(exc),
                            "reason": f"AgentWall internal error: {exc}", "rule_id": "internal.error"}
                writer.write(kv_line(resp) if kv else (json.dumps(resp, default=str) + "\n").encode())
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    if os.path.exists(sock_path):
        os.unlink(sock_path)
    old = os.umask(0o177)
    try:
        server = await asyncio.start_unix_server(handler, path=sock_path, limit=64 * 1024 * 1024)
    finally:
        os.umask(old)
    return server
