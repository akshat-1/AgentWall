"""Egress proxy HTTP edge cases: framing, streaming, masking, 100-continue, HEAD/204, connection handling."""

from __future__ import annotations

import asyncio
import hashlib
import time

import pytest

from agentwall.secrets_broker.mediator import BrokerSession, Live, make_placeholder
from agentwall.secrets_broker.store import Credential
from agentwall.wrappers.egress_proxy import MAX_INSPECT, EgressProxy, _close_head, _Dechunker

SECRET = "REAL-SECRET-0123456789abcdef"


class Core:
    def __init__(self):
        self.actions = []
        self.inbound_seen: list[str] = []

    async def evaluate(self, action):
        self.actions.append(action)
        return {"allow": True, "event_id": "e1"}

    async def inbound(self, content, actor, channel, meta):
        self.inbound_seen.append(content)
        return {"allow": True, "modified": False}


def _chunk(b: bytes) -> bytes:
    return b"%x\r\n%s\r\n" % (len(b), b)


async def _upstream(reader, writer):
    """Raw HTTP/1.1 server with deliberately awkward framing."""
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, path = lines[0].split(" ")[:2]
    hdrs = {ln.split(":", 1)[0].lower(): ln.split(":", 1)[1].strip() for ln in lines[1:] if ":" in ln}
    body = await reader.readexactly(int(hdrs.get("content-length", 0) or 0))
    w = writer.write
    if path == "/trickle":  # 300 KB of text in 4 KB writes, no Connection header (keep-alive by default)
        data = (b"line of text\n" * 25000)[:300_000]
        w(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(data))
        for i in range(0, len(data), 4096):
            w(data[i:i + 4096])
            await writer.drain()
            await asyncio.sleep(0)
    elif path == "/big":
        data = b"x" * (MAX_INSPECT + 500_000)
        w(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n"
          b"Keep-Alive: timeout=5\r\n\r\n" % len(data) + data)
    elif path in ("/echo-chunked", "/echo-chunked-bin"):  # reflect the Authorization header, split across chunks
        auth = hdrs.get("authorization", "").encode()
        payload = b"you sent: " + auth + b" (end)"
        ctype = b"text/plain" if path == "/echo-chunked" else b"application/octet-stream"
        w(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\nX-Echo: %s\r\n\r\n" % (ctype, auth))
        for i in range(0, len(payload), 7):
            w(_chunk(payload[i:i + 7]))
            await writer.drain()
        w(b"0\r\nX-Trailer: t\r\n\r\n")
    elif path == "/sse":
        w(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
        w(_chunk(b"data: first\n\n"))
        await writer.drain()
        await asyncio.sleep(1.0)
        w(_chunk(b"data: second\n\n") + b"0\r\n\r\n")
    elif path == "/head":
        w(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1234\r\n\r\n")
    elif path == "/204":
        w(b"HTTP/1.1 204 No Content\r\n\r\n")
    elif path == "/hints":
        w(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
          b"Content-Length: 2\r\n\r\nok")
    elif path == "/upload":
        out = f"{len(body)} {hashlib.sha256(body).hexdigest()} {hdrs.get('expect', '-')}".encode()
        w(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s" % (len(out), out))
    await writer.drain()
    writer.close()


@pytest.fixture
def run():
    """Run ``body(proxy_port, core, broker_placeholder)`` against a proxy with an upstream at up.test."""

    def go(body, broker: bool = False):
        async def main():
            up = await asyncio.start_server(_upstream, "127.0.0.1", 0)
            port = up.sockets[0].getsockname()[1]
            core = Core()
            bs = ph = None
            if broker:
                cred = Credential("svc", ["up.test"], "SVC_TOKEN", allow_http=True)
                ph = make_placeholder(cred)
                bs = BrokerSession(live=[Live(cred, SECRET, ph)])
            proxy = EgressProxy(core, None, {"up.test": ("127.0.0.1", port, True)}, broker=bs)
            await proxy.start(tcp=True)
            try:
                return await asyncio.wait_for(body(proxy.tcp_port, core, ph), 30)
            finally:
                await proxy.close()
                up.close()

        return asyncio.run(main())

    return go


async def _request(port: int, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    data = await r.read(-1)
    w.close()
    return data


def _split(resp: bytes) -> tuple[str, bytes]:
    head, _, body = resp.partition(b"\r\n\r\n")
    return head.decode("latin-1"), body


def test_multi_segment_text_is_complete_and_inspected(run):
    async def body(port, core, _):
        return await _request(port, b"GET http://up.test/trickle HTTP/1.1\r\nHost: up.test\r\n\r\n"), core

    resp, core = run(body)
    head, data = _split(resp)
    assert len(data) == 300_000 and "Content-Length: 300000" in head and "Connection: close" in head
    assert len(core.inbound_seen) == 1 and len(core.inbound_seen[0]) == 300_000


def test_large_body_streams_with_connection_close(run):
    async def body(port, core, _):
        return await _request(port, b"GET http://up.test/big HTTP/1.1\r\nHost: up.test\r\n\r\n")

    head, data = _split(run(body))
    assert len(data) == MAX_INSPECT + 500_000
    assert head.count("Connection:") == 1 and "Connection: close" in head and "Keep-Alive" not in head


@pytest.mark.parametrize("path", ["/echo-chunked", "/echo-chunked-bin"])
def test_reflected_secret_masked_across_chunks(run, path):
    async def body(port, core, ph):
        raw = (f"GET http://up.test{path} HTTP/1.1\r\nHost: up.test\r\nAuthorization: Bearer {ph}\r\n\r\n").encode()
        return await _request(port, raw), core

    resp, core = run(body, broker=True)
    assert SECRET.encode() not in resp
    head, data = _split(resp)
    assert "X-Echo: Bearer [agentwall:svc]" in head  # head masked, same length
    if "chunked" in head:
        data = _Dechunker().feed(data)
    assert data.startswith(b"you sent: Bearer [agentwall:svc]") and data.endswith(b" (end)")
    assert len(data) == len(b"you sent: Bearer " + SECRET.encode() + b" (end)")
    assert all(SECRET not in s for s in core.inbound_seen)
    assert all(SECRET not in str(a.meta) + str(a.target) for a in core.actions)


def test_sse_first_event_is_not_delayed(run):
    async def body(port, core, ph):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"GET http://up.test/sse HTTP/1.1\r\nHost: up.test\r\nAuthorization: Bearer {ph}\r\n\r\n".encode())
        t0 = time.monotonic()
        got = b""
        while b"first" not in got:
            got += await r.read(4096)
        first = time.monotonic() - t0
        got += await r.read(-1)
        w.close()
        return first, got

    first, got = run(body, broker=True)  # brokered: masked + re-chunked on the fly
    assert first < 0.5, first
    head, data = _split(got)
    assert _Dechunker().feed(data) == b"data: first\n\ndata: second\n\n"


def test_head_204_and_early_hints(run):
    async def body(port, core, _):
        h = await _request(port, b"HEAD http://up.test/head HTTP/1.1\r\nHost: up.test\r\n\r\n")
        n = await _request(port, b"GET http://up.test/204 HTTP/1.1\r\nHost: up.test\r\n\r\n")
        e = await _request(port, b"GET http://up.test/hints HTTP/1.1\r\nHost: up.test\r\n\r\n")
        return h, n, e

    h, n, e = run(body)
    assert "Content-Length: 1234" in _split(h)[0] and _split(h)[1] == b""
    assert _split(n)[0].startswith("HTTP/1.1 204") and _split(n)[1] == b""
    assert _split(e)[0].startswith("HTTP/1.1 200") and _split(e)[1] == b"ok"


@pytest.mark.parametrize("broker", [False, True])
def test_expect_100_continue_and_chunked_upload(run, broker):
    payload = bytes(range(256)) * 4000  # 1 MB binary

    async def body(port, core, ph):
        auth = f"Authorization: Bearer {ph}\r\n" if ph else ""
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write((f"POST http://up.test/upload HTTP/1.1\r\nHost: up.test\r\n{auth}Content-Length: {len(payload)}\r\n"
                 "Expect: 100-continue\r\n\r\n").encode())
        await w.drain()
        t0 = time.monotonic()
        interim = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 0.5)  # curl waits 1 s without it
        waited = time.monotonic() - t0
        w.write(payload)
        await w.drain()
        resp = await r.read(-1)
        w.close()
        chunked = b"".join(_chunk(payload[i:i + 70000]) for i in range(0, len(payload), 70000)) + b"0\r\n\r\n"
        resp2 = await _request(port, (f"PUT http://up.test/upload HTTP/1.1\r\nHost: up.test\r\n{auth}"
                                      "Transfer-Encoding: chunked\r\n\r\n").encode() + chunked)
        return interim, waited, resp, resp2

    interim, waited, resp, resp2 = run(body, broker=broker)
    want = f"{len(payload)} {hashlib.sha256(payload).hexdigest()} -".encode()  # Expect not forwarded
    assert interim.startswith(b"HTTP/1.1 100") and waited < 0.5
    assert _split(resp)[1] == want and _split(resp2)[1] == want


def test_dechunker_incremental_and_close_head():
    raw = _chunk(b"hello ") + _chunk(b"world") + b"0\r\nX-T: 1\r\n\r\n"
    for step in (1, 2, 3, 7, len(raw)):
        d = _Dechunker()
        out = b"".join(d.feed(raw[i:i + step]) for i in range(0, len(raw), step))
        assert out == b"hello world" and d.done
    with pytest.raises(ValueError):
        _Dechunker().feed(b"zz\r\n")
    h = _close_head(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nX: y\r\n\r\n")
    assert h == b"HTTP/1.1 200 OK\r\nX: y\r\nConnection: close\r\n\r\n"
