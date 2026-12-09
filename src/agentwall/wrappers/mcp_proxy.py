"""MCP proxy: ``agentwall mcp wrap --name <id> -- <server command>``.

Sits between an MCP client (the agent) and an MCP server, speaking the
newline-delimited JSON-RPC stdio transport. Every line is forwarded
**byte-for-byte** unless AgentWall has to intervene:

* client → server ``tools/call``: evaluated as an ``mcp_call`` action; a
  blocked call is answered locally with an ``isError`` tool result and never
  reaches the server.
* server → client ``tools/list`` result: logged and passed to the pinning
  hook (rug-pull guard); rejected tools are filtered out.
* server → client ``tools/call`` result: text content passes through the
  inbound pipeline (secret redaction, injection scanning).

``Transport`` is abstract so an HTTP/SSE transport can be added later.
"""

from __future__ import annotations

import abc
import asyncio
import json
import os
import sys
import threading
from typing import Any

from agentwall.wrappers import procs
from agentwall.wrappers.protocol import AsyncClient

MAX_LINE = 64 * 1024 * 1024


# --------------------------------------------------------------------------- transports


class Transport(abc.ABC):
    """A bidirectional message channel between client and server."""

    @abc.abstractmethod
    async def start(self) -> None: ...

    @abc.abstractmethod
    async def read_client(self) -> bytes | None: ...

    @abc.abstractmethod
    async def write_client(self, data: bytes) -> None: ...

    @abc.abstractmethod
    async def read_server(self) -> bytes | None: ...

    @abc.abstractmethod
    async def write_server(self, data: bytes) -> None: ...

    @abc.abstractmethod
    async def close_server_input(self) -> None: ...

    @abc.abstractmethod
    async def wait_server(self, timeout: float | None = None) -> int: ...

    server_pid: int | None = None


class StdioTransport(Transport):
    def __init__(self, command: list[str], env: dict[str, str] | None = None, cwd: str | None = None,
                 stdin=None, stdout=None, preexec=None):
        self.command = command
        self.env = env
        self.cwd = cwd
        self._stdin = stdin or sys.stdin.buffer
        self._stdout = stdout or sys.stdout.buffer
        self._preexec = preexec
        self.proc: asyncio.subprocess.Process | None = None
        self._client_q: asyncio.Queue[bytes | None] = asyncio.Queue()

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self.proc = await asyncio.create_subprocess_exec(
            *self.command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, env=self.env,
            cwd=self.cwd, limit=MAX_LINE,
            preexec_fn=procs.make_preexec(ctty=False, new_session=False, extra=self._preexec),
        )
        self.server_pid = self.proc.pid

        def reader() -> None:
            try:
                while True:
                    line = self._stdin.readline()
                    loop.call_soon_threadsafe(self._client_q.put_nowait, line if line else None)
                    if not line:
                        return
            except (OSError, ValueError):
                loop.call_soon_threadsafe(self._client_q.put_nowait, None)

        threading.Thread(target=reader, name="mcp-client-reader", daemon=True).start()

    async def read_client(self) -> bytes | None:
        return await self._client_q.get()

    async def write_client(self, data: bytes) -> None:
        self._stdout.write(data)
        self._stdout.flush()

    async def read_server(self) -> bytes | None:
        assert self.proc and self.proc.stdout
        try:
            line = await self.proc.stdout.readline()
        except (ValueError, asyncio.LimitOverrunError):
            line = await self.proc.stdout.read(MAX_LINE)
        return line or None

    async def write_server(self, data: bytes) -> None:
        assert self.proc and self.proc.stdin
        try:
            self.proc.stdin.write(data)
            await self.proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass

    async def close_server_input(self) -> None:
        if self.proc and self.proc.stdin and not self.proc.stdin.is_closing():
            self.proc.stdin.close()

    async def wait_server(self, timeout: float | None = None) -> int:
        assert self.proc
        try:
            return await asyncio.wait_for(self.proc.wait(), timeout)
        except asyncio.TimeoutError:
            self.proc.terminate()
            try:
                return await asyncio.wait_for(self.proc.wait(), 2.0)
            except asyncio.TimeoutError:
                self.proc.kill()
                return await self.proc.wait()


class HttpTransport(Transport):  # pragma: no cover - placeholder for v0.2
    """Streamable-HTTP / SSE transport (planned). Network traffic of HTTP MCP
    servers is already mediated by the egress proxy in v0.1."""

    def __init__(self, url: str):
        self.url = url

    async def start(self) -> None:
        raise NotImplementedError("HTTP/SSE MCP transport is planned for v0.2")

    async def read_client(self): raise NotImplementedError
    async def write_client(self, data): raise NotImplementedError
    async def read_server(self): raise NotImplementedError
    async def write_server(self, data): raise NotImplementedError
    async def close_server_input(self): raise NotImplementedError
    async def wait_server(self, timeout=None): raise NotImplementedError


# --------------------------------------------------------------------------- backends


class Backend(abc.ABC):
    @abc.abstractmethod
    async def call(self, msg: dict[str, Any]) -> dict[str, Any]: ...

    async def close(self) -> None:
        return None


class RemoteBackend(Backend):
    """Talks to a running supervisor over its control socket."""

    def __init__(self, sock: str):
        self.client = AsyncClient(sock)

    async def connect(self) -> None:
        await self.client.connect()

    async def call(self, msg: dict[str, Any]) -> dict[str, Any]:
        return await self.client.request(msg)

    async def close(self) -> None:
        await self.client.close()


class LocalBackend(Backend):
    """Standalone mode: an in-process SessionCore."""

    def __init__(self, core):
        self.core = core

    async def call(self, msg: dict[str, Any]) -> dict[str, Any]:
        return await self.core.handle(msg)


# --------------------------------------------------------------------------- proxy


def _blocked_result(req_id: Any, reason: str, rule_id: str) -> bytes:
    msg = {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": f"Blocked by AgentWall: {reason} [{rule_id}]"}],
            "isError": True,
        },
    }
    return (json.dumps(msg, separators=(",", ":")) + "\n").encode()


class McpProxy:
    def __init__(self, name: str, command: list[str], transport: Transport, backend: Backend,
                 fail_mode: str = "closed"):
        self.name = name
        self.actor = f"mcp:{name}"
        self.command = command
        self.transport = transport
        self.backend = backend
        self.fail_mode = fail_mode
        self.pending: dict[Any, dict[str, Any]] = {}  # request id -> {"method", "event_id", "tool"}
        self.blocked_tools: dict[str, str] = {}
        self.blocked_rules: dict[str, str] = {}
        self.stats = {"client_msgs": 0, "server_msgs": 0, "blocked": 0, "modified": 0, "invalid": 0}

    async def _call(self, msg: dict[str, Any]) -> dict[str, Any]:
        try:
            return await self.backend.call(msg)
        except Exception as exc:
            allow = self.fail_mode == "open"
            return {"ok": False, "allow": allow, "reason": f"AgentWall supervisor unreachable ({exc})",
                    "rule_id": "internal.error", "content": msg.get("content")}

    async def run(self) -> int:
        await self.transport.start()
        c2s = asyncio.create_task(self._client_to_server())
        s2c = asyncio.create_task(self._server_to_client())
        done, _ = await asyncio.wait({c2s, s2c}, return_when=asyncio.FIRST_COMPLETED)
        if s2c in done:
            # Server exited / closed stdout: nothing more to proxy.
            c2s.cancel()
            rc = await self.transport.wait_server(timeout=2.0)
        else:
            await self.transport.close_server_input()
            try:
                await asyncio.wait_for(s2c, timeout=5.0)
            except asyncio.TimeoutError:
                s2c.cancel()
            rc = await self.transport.wait_server(timeout=3.0)
        await self.backend.close()
        return rc

    # ---------------------------------------------------------------- client → server
    async def _client_to_server(self) -> None:
        while True:
            line = await self.transport.read_client()
            if line is None:
                return
            self.stats["client_msgs"] += 1
            try:
                msg = json.loads(line)
            except ValueError:
                self.stats["invalid"] += 1
                await self.transport.write_server(line)
                continue
            if isinstance(msg, list):
                forward = []
                for item in msg:
                    if isinstance(item, dict) and not await self._handle_request(item):
                        continue
                    forward.append(item)
                if forward:
                    await self.transport.write_server((json.dumps(forward, separators=(",", ":")) + "\n").encode())
                continue
            if isinstance(msg, dict) and not await self._handle_request(msg):
                continue
            await self.transport.write_server(line)

    async def _handle_request(self, msg: dict[str, Any]) -> bool:
        """Return True to forward ``msg`` to the server."""
        method = msg.get("method")
        req_id = msg.get("id")
        if method is None:
            return True  # a response from client (e.g. to sampling) — forward
        if req_id is not None:
            self.pending[req_id] = {"method": method}
        if method != "tools/call":
            return True
        params = msg.get("params") or {}
        tool = str(params.get("name") or "")
        meta: dict[str, Any] = {"server": self.name, "request_id": req_id}
        if tool in self.blocked_tools:
            meta["pin_blocked"] = self.blocked_tools[tool]
            meta["pin_rule"] = self.blocked_rules.get(tool, "mcp.rug_pull")
        resp = await self._call({"op": "evaluate", "action": {
            "actor": self.actor, "action_type": "mcp_call", "target": tool,
            "payload": params.get("arguments"), "cwd": os.getcwd(), "meta": meta,
        }})
        if tool in self.blocked_tools and resp.get("decision") != "AUTO_ALLOW":
            resp = {**resp, "allow": False, "reason": self.blocked_tools[tool],
                    "rule_id": self.blocked_rules.get(tool, "mcp.rug_pull")}
        if not resp.get("allow"):
            self.stats["blocked"] += 1
            self.pending.pop(req_id, None)
            if req_id is not None:
                await self.transport.write_client(
                    _blocked_result(req_id, resp.get("reason") or "blocked by policy", resp.get("rule_id") or "?")
                )
            if resp.get("event_id"):
                await self._call({"op": "complete", "event_id": resp["event_id"], "exit_code": None, "blocked": True})
            return False
        if req_id is not None:
            self.pending[req_id].update({"event_id": resp.get("event_id"), "tool": tool})
        return True

    # ---------------------------------------------------------------- server → client
    async def _server_to_client(self) -> None:
        while True:
            line = await self.transport.read_server()
            if line is None:
                return
            self.stats["server_msgs"] += 1
            try:
                msg = json.loads(line)
            except ValueError:
                self.stats["invalid"] += 1
                await self.transport.write_client(line)
                continue
            if isinstance(msg, dict):
                out = await self._handle_response(msg)
                if out is not None:
                    self.stats["modified"] += 1
                    await self.transport.write_client((json.dumps(out, separators=(",", ":")) + "\n").encode())
                    continue
            await self.transport.write_client(line)

    async def _handle_response(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Return a replacement message, or None to forward the original bytes."""
        if "method" in msg or "id" not in msg:
            return None  # server request / notification
        info = self.pending.pop(msg.get("id"), None)
        if not info:
            return None
        method = info["method"]
        if method == "tools/list" and isinstance(msg.get("result"), dict):
            return await self._on_tools_list(msg)
        if method == "tools/call":
            return await self._on_tools_result(msg, info)
        return None

    async def _on_tools_list(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        tools = msg["result"].get("tools") or []
        await self._call({"op": "evaluate", "action": {
            "actor": self.actor, "action_type": "mcp_call", "target": "tools/list",
            "payload": {"tools": [t.get("name") for t in tools if isinstance(t, dict)]},
            "meta": {"server": self.name, "protocol_only": True, "count": len(tools)},
        }})
        resp = await self._call({"op": "mcp_tools", "server": self.name, "command": self.command, "tools": tools})
        blocked: dict[str, str] = resp.get("blocked") or {}
        if not resp.get("ok", True) and self.fail_mode != "open":
            blocked = {t.get("name"): resp.get("reason", "verification failed") for t in tools if isinstance(t, dict)}
        self.blocked_tools = dict(blocked)
        self.blocked_rules = dict(resp.get("blocked_rules") or {})
        if not blocked:
            return None
        out = json.loads(json.dumps(msg))
        out["result"]["tools"] = [t for t in tools if not (isinstance(t, dict) and t.get("name") in blocked)]
        return out

    async def _on_tools_result(self, msg: dict[str, Any], info: dict[str, Any]) -> dict[str, Any] | None:
        event_id = info.get("event_id")
        result = msg.get("result")
        replacement = None
        if isinstance(result, dict):
            content = result.get("content")
            if isinstance(content, list):
                new_content = []
                changed = False
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                        r = await self._call({"op": "inbound", "actor": self.actor, "channel": f"tool:{info.get('tool')}",
                                              "content": item["text"], "meta": {"server": self.name}})
                        if not r.get("allow", True):
                            replacement = json.loads(json.dumps(msg))
                            replacement["result"] = {
                                "content": [{"type": "text", "text": f"Blocked by AgentWall: {r.get('reason')} [{r.get('rule_id')}]"}],
                                "isError": True,
                            }
                            break
                        if r.get("modified") and isinstance(r.get("content"), str):
                            item = dict(item, text=r["content"])
                            changed = True
                    new_content.append(item)
                if replacement is None and changed:
                    replacement = json.loads(json.dumps(msg))
                    replacement["result"]["content"] = new_content
        if event_id:
            status = "error" if "error" in msg or (isinstance(result, dict) and result.get("isError")) else "ok"
            await self._call({"op": "complete", "event_id": event_id, "exit_code": None, "result": status})
        return replacement


# --------------------------------------------------------------------------- entry point


def _supervisor_reachable(sock: str | None) -> bool:
    if not sock or not os.path.exists(sock):
        return False
    from agentwall.wrappers.protocol import SyncClient

    try:
        with SyncClient(sock, timeout=3.0) as c:
            return bool(c.request({"op": "ping"}).get("ok"))
    except (OSError, ValueError, RuntimeError):
        return False


async def run_wrap(name: str, command: list[str], preset: str | None = None, sandbox: str | None = None,
                   env_allow: list[str] | None = None) -> int:
    sock = os.environ.get("AGENTWALL_SOCK")
    env = dict(os.environ)
    env["AGENTWALL_ACTOR"] = f"mcp:{name}"
    if _supervisor_reachable(sock):
        backend = RemoteBackend(sock)  # type: ignore[arg-type]
        await backend.connect()
        try:
            await backend.client.request({"op": "register", "pid": os.getpid(), "kind": "mcp", "name": name})
        except Exception:
            pass
        fail_mode = os.environ.get("AGENTWALL_FAIL_MODE", "closed")
        transport = StdioTransport(command, env=env)
        proxy = McpProxy(name, command, transport, backend, fail_mode=fail_mode)
        return await proxy.run()

    from agentwall.wrappers.standalone import standalone_mcp

    return await standalone_mcp(name, command, env, preset=preset, sandbox=sandbox, env_allow=env_allow)
