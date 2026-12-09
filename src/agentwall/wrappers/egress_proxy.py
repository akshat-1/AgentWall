"""Local egress mediator: an HTTP forward proxy (CONNECT + plain HTTP).

Listens on a unix socket (bridged into ``--unshare-net`` sandboxes by
``_sandbox-init``) and optionally on ``127.0.0.1:<ephemeral>`` for backends
without network isolation.

Per request:
1. resolve the host (all A/AAAA records),
2. evaluate a ``network`` action (allowlist, SSRF, DLP on URL/headers/body),
3. connect to the **validated IP** only, so a DNS answer cannot change between
   check and use (rebinding).

HTTPS is mediated at the CONNECT/host level, except for hosts bound to a
brokered credential (``secrets_broker``): those are TLS-terminated with a
per-session, name-constrained CA so placeholders can be swapped for the real
secret here, after the policy decision, and every request is evaluated with its
full URL, method and body. Plain-HTTP bodies are scanned and text responses pass
through the inbound pipeline (secret redaction / injection scanning).
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
from typing import Awaitable, Callable
from urllib.parse import urlsplit

from agentwall.guards.network import normalize_ip, parse_target
from agentwall.policy.models import Action, ActionType

MAX_HEAD = 64 * 1024
MAX_BODY = 16 * 1024 * 1024
MAX_INSPECT = 2 * 1024 * 1024

Resolver = Callable[[str, int], Awaitable[list[str]]]


def resolver_from_env(value: str | None):
    """``AGENTWALL_UNSAFE_TEST_RESOLVE="host=ip:port;host2=ip;host3=!ip"`` — test-only DNS overrides.

    Mapped addresses are exempt from the private-address check (they point at
    local mock servers). ``!ip`` is a plain DNS answer that is *not* exempt (used
    to simulate DNS rebinding). Read once by the supervisor; agents cannot change it.
    """
    if not value:
        return None
    table: dict[str, tuple[str, int | None]] = {}
    for item in value.split(";"):
        if "=" not in item:
            continue
        host, addr = item.split("=", 1)
        addr = addr.strip()
        trusted = not addr.startswith("!")
        ip, _, port = addr.lstrip("!").partition(":")
        table[host.strip().lower()] = (ip.strip(), int(port) if port else None, trusted)
    return table


# ------------------------------------------------------------------ credential broker
async def _read_all(reader, limit: int) -> tuple[bytes, bool]:
    """Read until EOF or ``limit``+1 bytes. Returns (data, complete)."""
    buf = bytearray()
    while len(buf) <= limit:
        chunk = await reader.read(65536)
        if not chunk:
            return bytes(buf), True
        buf += chunk
    return bytes(buf), False


def _feed(data: bytes) -> asyncio.StreamReader:
    r = asyncio.StreamReader(limit=MAX_HEAD)
    r.feed_data(data)
    r.feed_eof()
    return r


class _BrokerMixin:
    """Credential-broker request path (see ``agentwall.secrets_broker``)."""

    async def _mitm(self, reader, writer, host: str, port: int) -> None:
        """TLS-terminate a tunnel to a credential-bound host and mediate each request in it."""
        import ssl

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        try:
            await writer.start_tls(self.broker.server_ctx)
        except (ssl.SSLError, ConnectionError, OSError):
            return  # client refused our certificate (not using the session CA bundle)
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ssl.SSLError, ConnectionError):
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 3 or not parts[1].startswith("/"):
            await self._reply(writer, 400, "Bad Request", "AgentWall: malformed request\n")
            return
        headers = [(h.split(":", 1)[0].strip(), h.split(":", 1)[1].strip()) for h in lines[1:] if ":" in h]
        try:
            body = await self._read_body(reader, headers, writer)
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            await self._reply(writer, 400, "Bad Request", f"AgentWall: {exc}\n")
            return
        url = f"https://{host}{'' if port == 443 else f':{port}'}{parts[1]}"
        await self._brokered(writer, parts[0].upper(), url, headers, body, host, port, tls=True)


    async def _brokered(self, writer, method: str, url: str, headers, body: bytes, host: str, port: int,
                        tls: bool) -> None:
        """Evaluate a request carrying placeholders (neutralised), then send it with real secrets swapped in."""
        b = self.broker
        hv = "\n".join(v for _, v in headers)
        btext = body.decode("latin-1") if body else ""
        wrong = b.misdirected(host, url, hv, btext)
        used = [lv.cred.name for lv in b.present(url, hv, btext) if lv.cred.matches(host)]
        meta = {"broker": used, "broker_wrong_host": wrong}
        if used and not tls and not all(lv.cred.allow_http for lv in b.bound(host) if lv.cred.name in used):
            meta["broker_plaintext"] = used
        shown_headers = [(k, b.neutralize(v)) for k, v in headers]
        shown_body = b.neutralize(body[:MAX_INSPECT].decode("utf-8", "replace")) if body else None
        resp, connect_to = await self._decide(b.neutralize(url), method, host, port, payload=shown_body,
                                              headers=shown_headers, extra_meta=meta)
        if not resp.get("allow"):
            await self._reply(writer, 403, "Forbidden", f"Blocked by AgentWall: {resp.get('reason')} "
                              f"[{resp.get('rule_id')}]\n", {"X-AgentWall-Rule": str(resp.get("rule_id"))})
            return
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        swap = not meta.get("broker_plaintext")  # audit mode: never put a secret on the wire in cleartext
        path = b.swap(host, path) if swap else path
        real_body = (b.swap_bytes(host, body, body=True) if swap else body) if body else b""
        hop = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "trailer",
               "transfer-encoding", "upgrade", "content-length", "accept-encoding", "host", "expect"}
        hostport = host if port in (80, 443) else f"{host}:{port}"
        out = [f"{method} {path} HTTP/1.1", f"Host: {hostport}"]
        out += [f"{k}: {b.swap(host, v) if swap else v}" for k, v in headers if k.lower() not in hop]
        out += [f"Content-Length: {len(real_body)}"] if real_body or method in ("POST", "PUT", "PATCH") else []
        out += ["Accept-Encoding: identity", "Connection: close", "", ""]
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(
                *connect_to, ssl=b.upstream_ctx if tls else None, server_hostname=host if tls else None), timeout=15)
        except Exception as exc:  # noqa: BLE001 - TLS / network errors
            await self._reply(writer, 502, "Bad Gateway", f"AgentWall could not reach {host}:{port}: {exc}\n")
            return
        uw.write("\r\n".join(out).encode("latin-1") + real_body)
        from agentwall.secrets_broker.mediator import Masker

        try:
            await uw.drain()
            await self._relay_response(ur, writer, resp.get("event_id"), b.neutralize(url), method,
                                       Masker(b.masks()))
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                uw.close()
            except Exception:
                pass


class EgressProxy(_BrokerMixin):
    def __init__(self, core, ctx, resolver: dict | None = None, actor: str = "agent", broker=None):
        self.broker = broker
        self.core = core
        self.ctx = ctx
        self.test_map = resolver or {}
        self.actor = actor
        self.servers: list[asyncio.AbstractServer] = []
        self.tcp_port = 0
        self.unix_path: str | None = None
        self.requests = 0
        self.tasks: set[asyncio.Task] = set()

    def _agent_endpoint(self, target: str) -> bool:
        if self.ctx is None:
            return False
        from agentwall.guards.network import is_agent_endpoint

        return is_agent_endpoint(target, list(getattr(self.ctx, "agent_hosts", []) or []),
                                 list(getattr(self.ctx, "agent_local", []) or []))

    async def start(self, unix_path: str | None = None, tcp: bool = False) -> None:
        if unix_path:
            if os.path.exists(unix_path):
                os.unlink(unix_path)
            old = os.umask(0o111)
            try:
                self.servers.append(await asyncio.start_unix_server(self._handle, path=unix_path, limit=MAX_HEAD))
            finally:
                os.umask(old)
            self.unix_path = unix_path
        if tcp:
            srv = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=MAX_HEAD)
            self.tcp_port = srv.sockets[0].getsockname()[1]
            self.servers.append(srv)

    async def close(self) -> None:
        for s in self.servers:
            s.close()
        for t in list(self.tasks):  # open tunnels / streams: end them rather than leak pending tasks
            t.cancel()
        if self.tasks:
            await asyncio.wait(list(self.tasks), timeout=1.0)
        for s in self.servers:
            try:
                await asyncio.wait_for(s.wait_closed(), 1.0)
            except (asyncio.TimeoutError, Exception):
                pass

    # ---------------------------------------------------------------- resolution
    async def resolve(self, host: str, port: int) -> tuple[list[str], tuple[str, int] | None, bool]:
        """Return (addresses, connect_to, test_mapped)."""
        mapped = self.test_map.get(host.lower())
        if mapped:
            ip, mport, trusted = mapped
            return [ip], (ip, mport or port), trusted
        ip = normalize_ip(host)
        if ip is not None:
            return [str(ip)], (str(ip), port), False
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=1), timeout=10)
        except (OSError, asyncio.TimeoutError):
            return [], None, False
        addrs = list(dict.fromkeys(i[4][0] for i in infos))
        if not addrs:
            return [], None, False
        # Prefer IPv4 for compatibility; any address is fine since *all* were validated.
        addrs_sorted = sorted(addrs, key=lambda a: isinstance(ipaddress.ip_address(a.split("%")[0]), ipaddress.IPv6Address))
        return addrs, (addrs_sorted[0], port), False

    # ------------------------------------------------------------------ handler
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
        try:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                return
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 3:
                await self._reply(writer, 400, "Bad Request", "malformed request line")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            headers = [(h.split(":", 1)[0].strip(), h.split(":", 1)[1].strip()) for h in lines[1:] if ":" in h]
            self.requests += 1
            if method == "CONNECT":
                await self._connect(reader, writer, target)
            elif "://" in target:
                await self._http(reader, writer, method, target, version, headers)
            else:
                await self._reply(writer, 400, "Bad Request", "AgentWall egress proxy expects proxy requests")
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _reply(self, writer: asyncio.StreamWriter, code: int, status: str, body: str,
                     extra: dict[str, str] | None = None) -> None:
        data = body.encode()
        hdrs = {"Content-Type": "text/plain; charset=utf-8", "Content-Length": str(len(data)),
                "Connection": "close", **(extra or {})}
        head = f"HTTP/1.1 {code} {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        writer.write(head.encode() + data)
        try:
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _decide(self, target: str, method: str, host: str, port: int, payload=None, headers=None,
                      extra_meta: dict | None = None):
        addrs, connect_to, mapped = await self.resolve(host, port)
        meta = {"method": method, "resolved": addrs, "via": "egress-proxy", **(extra_meta or {})}
        if mapped:
            meta["test_mapped"] = addrs
        if headers:
            meta["headers"] = {k: v for k, v in headers if k.lower() not in ("host", "content-length")}
        action = Action(actor=self.actor, action_type=ActionType.NETWORK, target=target, payload=payload, meta=meta)
        resp = await self.core.evaluate(action)
        if resp.get("allow") and connect_to is None:
            resp = dict(resp, allow=False, reason=f"Could not resolve {host}.", rule_id="network.dns_failure")
        return resp, connect_to

    async def _connect(self, reader, writer, target: str) -> None:
        _, host, port = parse_target("tcp://" + target)
        port = port or 443
        url = {443: f"https://{host}", 80: f"http://{host}"}.get(port, f"tcp://{host}:{port}")
        broker = self.broker is not None and self.broker.intercepts(host)
        resp, connect_to = await self._decide(url, "CONNECT", host, port,
                                              extra_meta={"broker_tunnel": True} if broker else None)
        if not resp.get("allow"):
            await self._reply(writer, 403, "Forbidden", f"Blocked by AgentWall: {resp.get('reason')} "
                              f"[{resp.get('rule_id')}]\n", {"X-AgentWall-Rule": str(resp.get("rule_id"))})
            return
        if broker:
            await self._mitm(reader, writer, host, port)
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(*connect_to), timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            await self._reply(writer, 502, "Bad Gateway", f"AgentWall could not reach {host}:{port}: {exc}\n")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(_pipe(reader, uw), _pipe(ur, writer))

    async def _read_body(self, reader, headers, writer=None) -> bytes:
        h = {k.lower(): v for k, v in headers}
        chunked = "chunked" in h.get("transfer-encoding", "").lower()
        n = int(h.get("content-length") or 0) if not chunked else 0
        if n > MAX_BODY:
            raise ValueError("request body too large")
        if writer is not None and h.get("expect", "").lower() == "100-continue" and (n or chunked):
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")  # or curl & co. stall ~1 s before sending the body
            await writer.drain()
        if chunked:
            body = b""
            while True:
                size_line = await reader.readuntil(b"\r\n")
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while (await reader.readuntil(b"\r\n")) != b"\r\n":  # trailers
                        pass
                    break
                body += await reader.readexactly(size)
                await reader.readexactly(2)
                if len(body) > MAX_BODY:
                    raise ValueError("request body too large")
            return body
        return await reader.readexactly(n) if n else b""

    async def _http(self, reader, writer, method, target, version, headers) -> None:
        parts = urlsplit(target)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            body = await self._read_body(reader, headers, writer)
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            await self._reply(writer, 400, "Bad Request", f"AgentWall: {exc}\n")
            return
        if self.broker is not None:
            hv = "\n".join(v for _, v in headers)
            btext = body.decode("latin-1") if body else ""
            if self.broker.present(target, hv, btext):
                await self._brokered(writer, method, target, headers, body, host, port, tls=False)
                return
        text_body = body[:MAX_INSPECT].decode("utf-8", "replace") if body else None
        resp, connect_to = await self._decide(target, method, host, port, payload=text_body, headers=headers)
        if not resp.get("allow"):
            await self._reply(writer, 403, "Forbidden", f"Blocked by AgentWall: {resp.get('reason')} "
                              f"[{resp.get('rule_id')}]\n", {"X-AgentWall-Rule": str(resp.get("rule_id"))})
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(*connect_to), timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            await self._reply(writer, 502, "Bad Gateway", f"AgentWall could not reach {host}:{port}: {exc}\n")
            return
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        hop = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "trailer",
               "transfer-encoding", "upgrade", "content-length", "expect", "accept-encoding"}
        out = [f"{method} {path} HTTP/1.1"]
        out += [f"{k}: {v}" for k, v in headers if k.lower() not in hop]
        out += [f"Content-Length: {len(body)}"] if body or method in ("POST", "PUT", "PATCH") else []
        out += ["Accept-Encoding: identity", "Connection: close", "", ""]  # identity: inspect what the agent reads
        uw.write("\r\n".join(out).encode("latin-1") + body)
        try:
            await uw.drain()
            await self._relay_response(ur, writer, resp.get("event_id"), target, method)
        finally:
            uw.close()

    async def _relay_response(self, ur, writer, event_id, target, method: str = "GET", masker=None) -> None:
        """Relay the upstream response. Text bodies go through the inbound pipeline; for brokered requests
        ``masker`` replaces any secret the server reflects (head and body, across read and chunk boundaries)
        before anything else - the agent, the pipeline, the audit log - sees it."""
        try:
            while True:
                head = await ur.readuntil(b"\r\n\r\n")
                status = _status(head)
                if not (100 <= status < 200) or status == 101:
                    break  # informational responses (103 Early Hints …) are dropped
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            await self._reply(writer, 502, "Bad Gateway", "AgentWall: no valid response from upstream\n")
            return
        if masker is not None:
            from agentwall.secrets_broker.mediator import Masker

            hm = Masker(masker.masks)
            head = hm.feed(head) + hm.flush()
        hl = head.decode("latin-1").split("\r\n")
        hdrs = [(h.split(":", 1)[0].strip(), h.split(":", 1)[1].strip()) for h in hl[1:] if ":" in h]
        h = {k.lower(): v for k, v in hdrs}
        if method == "HEAD" or status in (204, 304):
            writer.write(_close_head(head))  # no body; keep Content-Length as sent
            await writer.drain()
            return
        chunked = "chunked" in h.get("transfer-encoding", "").lower()
        ctype = h.get("content-type", "")
        inspect = (ctype.startswith(("text/", "application/json", "application/xml", "application/javascript"))
                   and not ctype.startswith("text/event-stream")  # streaming: never buffer
                   and not self._agent_endpoint(target)  # the agent's own model replies are not "inbound data"
                   and hasattr(self.core, "inbound"))
        data, complete = await _read_all(ur, MAX_INSPECT) if inspect else (b"", False)
        if not complete:  # SSE, binary, large: stream, never buffer
            await _stream_body(ur, writer, _close_head(head), data, chunked, masker)
            return
        body = _Dechunker().feed(data) if chunked else data
        if masker is not None:
            body = masker.feed(body) + masker.flush()
        r = await self.core.inbound(body.decode("utf-8", "replace"), self.actor, f"http:{target}", {"url": target})
        if not r.get("allow", True):
            await self._reply(writer, 403, "Forbidden", f"AgentWall withheld this response: {r.get('reason')}\n")
            return
        new_body = (r.get("content") or "").encode() if r.get("modified") else body
        keep = [(k, v) for k, v in hdrs if k.lower() not in ("content-length", "transfer-encoding", "connection",
                                                             "keep-alive", "trailer")]
        out = hl[0] + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in keep)
        out += f"Content-Length: {len(new_body)}\r\nConnection: close\r\n\r\n"
        writer.write(out.encode("latin-1") + new_body)
        await writer.drain()


def _status(head: bytes) -> int:
    try:
        return int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def _close_head(head: bytes) -> bytes:
    """The response head with ``Connection: close``: the proxy serves one request per client connection."""
    lines = head.decode("latin-1").split("\r\n")
    keep = [ln for ln in lines[1:] if ln and ln.split(":", 1)[0].strip().lower()
            not in ("connection", "keep-alive", "proxy-connection")]
    return ("\r\n".join([lines[0], *keep, "Connection: close"]) + "\r\n\r\n").encode("latin-1")


class _Dechunker:
    """Incremental ``Transfer-Encoding: chunked`` decoder."""

    def __init__(self) -> None:
        self.buf = b""
        self.left = 0
        self.state = "size"
        self.done = False

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = bytearray()
        while not self.done:
            if self.state == "data":
                take = self.buf[:self.left]
                out += take
                self.buf = self.buf[len(take):]
                self.left -= len(take)
                if self.left:
                    break
                self.state = "crlf"
            elif self.state == "crlf":
                if len(self.buf) < 2:
                    break
                self.buf, self.state = self.buf[2:], "size"
            else:  # size line or trailer line
                i = self.buf.find(b"\r\n")
                if i < 0:
                    break
                line, self.buf = self.buf[:i], self.buf[i + 2:]
                if self.state == "trailer":
                    self.done = not line
                    continue
                size = int(line.split(b";")[0].strip() or b"0", 16)  # ValueError on garbage
                if size == 0:
                    self.state = "trailer"
                else:
                    self.left, self.state = size, "data"
        return bytes(out)


async def _stream_body(ur, writer, head: bytes, first: bytes, chunked: bool, masker) -> None:
    try:
        writer.write(head)
        if masker is None:
            writer.write(first)
            await writer.drain()
            await _pipe(ur, writer)
            return
        dc = _Dechunker() if chunked else None  # mask the payload, not the framing, then re-chunk

        async def emit(raw: bytes, final: bool = False) -> None:
            payload = dc.feed(raw) if dc is not None else raw
            out = masker.feed(payload) if payload else b""
            if final:
                out += masker.flush()
            if dc is not None:
                out = (b"%x\r\n%s\r\n" % (len(out), out) if out else b"") + (b"0\r\n\r\n" if final else b"")
            if out:
                writer.write(out)
                await writer.drain()

        await emit(first)
        while dc is None or not dc.done:
            chunk = await ur.read(65536)
            if not chunk:
                break
            await emit(chunk)
        await emit(b"", final=True)
    except (ConnectionError, OSError, ValueError):
        pass


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass
