"""Control-socket wire protocol: newline-delimited JSON over AF_UNIX.

Kept import-light (``json``, ``socket``, ``os``) because the shell shim and
agent hooks import it on every intercepted command.

Ops (client → supervisor):
  evaluate  {"op":"evaluate","action":{...}}            → {"ok","allow","decision","event_id",...}
  complete  {"op":"complete","event_id":..,"exit_code"} → {"ok"}
  inbound   {"op":"inbound","actor","channel","content"}→ {"ok","content","action",...}
  mcp_tools {"op":"mcp_tools","server","command","tools"} → {"ok","allowed":[..],"blocked":{..}}
  register  {"op":"register","pid","kind","name"}       → {"ok"}
  ping      {"op":"ping"}                                → {"ok","session_id"}
"""

from __future__ import annotations

import json
import socket
from typing import Any

MAX_LINE = 64 * 1024 * 1024


class ProtocolError(RuntimeError):
    pass


def encode(msg: dict[str, Any]) -> bytes:
    return (json.dumps(msg, separators=(",", ":"), default=str) + "\n").encode()


class SyncClient:
    """Blocking client for short-lived processes (shim, hooks)."""

    def __init__(self, path: str, timeout: float | None = None):
        self.path = path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5.0)
        self.sock.connect(path)
        self.sock.settimeout(timeout)
        self._buf = b""

    def request(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.sock.sendall(encode(msg))
        while b"\n" not in self._buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ProtocolError("supervisor closed the connection")
            self._buf += chunk
            if len(self._buf) > MAX_LINE:
                raise ProtocolError("response too large")
        line, self._buf = self._buf.split(b"\n", 1)
        return json.loads(line)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "SyncClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncClient:
    """asyncio client used by long-lived proxies (MCP proxy, net bridge)."""

    def __init__(self, path: str):
        self.path = path
        self.reader = None
        self.writer = None
        import asyncio

        self._lock = asyncio.Lock()

    async def connect(self) -> "AsyncClient":
        import asyncio

        self.reader, self.writer = await asyncio.open_unix_connection(self.path, limit=MAX_LINE)
        return self

    async def request(self, msg: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            if self.writer is None:
                await self.connect()
            assert self.writer is not None and self.reader is not None
            self.writer.write(encode(msg))
            await self.writer.drain()
            line = await self.reader.readline()
            if not line:
                raise ProtocolError("supervisor closed the connection")
            return json.loads(line)

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
