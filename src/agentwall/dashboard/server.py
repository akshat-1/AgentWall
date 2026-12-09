"""The dashboard HTTP server (stdlib only).

Security model: the server binds 127.0.0.1 only and generates a random token per launch. The
printed URL carries it once (``/?token=…``); the server swaps it for an ``HttpOnly;
SameSite=Strict`` cookie and redirects, so the token leaves the address bar. Every request must
present the cookie, and a ``Host`` header naming this exact loopback origin, which defeats DNS
rebinding. State-changing requests (undo) also need a matching ``Origin`` and a CSRF header.
Responses carry a strict CSP (no inline script, no third-party anything), and the UI renders audit
data only through ``textContent``: commands, URLs and tool output in the audit log are
attacker-influenced.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agentwall.audit.store import AuditStore
from agentwall.localhttp import LocalHTTPServer
from agentwall.dashboard import data

STATIC = {"app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
MAX_DIFF = 400_000
SID = r"([A-Za-z0-9_-]{1,64})"
STEP = r"(u?[0-9]{1,9})"


def _static(name: str) -> bytes:
    return resources.files("agentwall.dashboard").joinpath("static", name).read_bytes()


class Dashboard:
    def __init__(self, port: int = 0, db_path=None):
        self.token = secrets.token_urlsafe(32)
        self.csrf = hmac.new(self.token.encode(), b"csrf", hashlib.sha256).hexdigest()
        self.db_path = db_path
        self.httpd = LocalHTTPServer(("127.0.0.1", port), _handler(self))
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.cookie = f"agentwall_dash_{self.port}"
        self.origins = {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"}
        self.hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"

    def store(self) -> AuditStore:
        return AuditStore(self.db_path, readonly=True)

    def serve_forever(self) -> None:
        self.httpd.serve_forever(poll_interval=0.25)

    def start(self) -> "Dashboard":
        self._thread = threading.Thread(target=self.serve_forever, name="agentwall-dashboard", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _handler(dash: Dashboard):
    class H(BaseHTTPRequestHandler):
        server_version = "agentwall-dashboard"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet: the terminal belongs to the user
            pass

        # ------------------------------------------------------------ plumbing
        def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for k, v in {**SECURITY_HEADERS, "Content-Type": ctype, "Content-Length": str(len(body)),
                         **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj: Any, status: int = 200, extra: dict[str, str] | None = None) -> None:
            self._send(status, json.dumps(obj, default=str).encode(), "application/json; charset=utf-8", extra)

        def _host_ok(self) -> bool:
            return (self.headers.get("Host") or "") in dash.hosts

        def _authed(self) -> bool:
            c = SimpleCookie()
            try:
                c.load(self.headers.get("Cookie") or "")
            except Exception:
                return False
            m = c.get(dash.cookie)
            return bool(m) and hmac.compare_digest(m.value.encode(), dash.token.encode())

        def _gate(self) -> bool:
            if not self._host_ok():
                self._send(403, b"Forbidden: unexpected Host header\n", "text/plain; charset=utf-8")
                return False
            if not self._authed():
                self._send(401, b"AgentWall dashboard: open the URL printed by `agentwall dashboard` (it carries "
                                b"a one-time token).\n", "text/plain; charset=utf-8")
                return False
            return True

        # ------------------------------------------------------------ GET
        def do_GET(self) -> None:  # noqa: N802
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            if u.path == "/" and "token" in q:
                if not self._host_ok():
                    self._send(403, b"Forbidden: unexpected Host header\n", "text/plain; charset=utf-8")
                    return
                if hmac.compare_digest(q["token"][0].encode(), dash.token.encode()):
                    self._send(303, b"", "text/plain", {
                        "Location": "/",
                        "Set-Cookie": f"{dash.cookie}={dash.token}; HttpOnly; SameSite=Strict; Path=/"})
                else:
                    self._send(401, b"Invalid or expired dashboard token.\n", "text/plain; charset=utf-8")
                return
            if not self._gate():
                return
            try:
                if u.path == "/":
                    html = _static("index.html").replace(b"{{CSRF}}", dash.csrf.encode())
                    self._send(200, html, "text/html; charset=utf-8")
                elif u.path.startswith("/static/") and u.path[8:] in STATIC:
                    self._send(200, _static(u.path[8:]), STATIC[u.path[8:]])
                elif u.path.startswith("/api/"):
                    self._api_get(u.path, q)
                else:
                    self._send(404, b"Not found\n", "text/plain; charset=utf-8")
            except ApiError as exc:
                self._json({"error": str(exc)}, exc.status)
            except Exception as exc:  # local tool: say what broke
                self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

        do_HEAD = do_GET

        def _api_get(self, path: str, q: dict[str, list[str]]) -> None:
            st = dash.store()
            try:
                if path == "/api/sessions":
                    return self._json(data.sessions(st))
                if m := re.fullmatch(rf"/api/sessions/{SID}", path):
                    s = data.session(st, m[1]) or _404("session")
                    return self._json({**s, "chain": st.verify_chain(m[1])})
                if m := re.fullmatch(rf"/api/sessions/{SID}/events", path):
                    after = int((q.get("after") or ["0"])[0] or 0)
                    return self._json(data.events(st, m[1], after=after))
                if m := re.fullmatch(rf"/api/sessions/{SID}/threats", path):
                    return self._json(data.threats(st, m[1]))
                if m := re.fullmatch(r"/api/events/([0-9a-f]{8,64})", path):
                    return self._json(data.event(st, m[1]) or _404("event"))
                if m := re.fullmatch(rf"/api/sessions/{SID}/steps/{STEP}/diff", path):
                    return self._json(_diff(st, m[1], m[2]))
                if m := re.fullmatch(rf"/api/sessions/{SID}/receipt", path):
                    return self._receipt(st, m[1])
                if m := re.fullmatch(rf"/api/sessions/{SID}/verify", path):
                    return self._json(_verify(st, m[1]))
                raise ApiError(404, "unknown endpoint")
            finally:
                st.close()

        def _receipt(self, st: AuditStore, sid: str) -> None:
            from agentwall.receipts import receipt as R

            redact = (urlsplit(self.path).query or "").find("redact=1") >= 0
            try:
                doc = R.issue(st, sid, redact=redact)
            except R.ReceiptError as exc:
                raise ApiError(404, str(exc)) from exc
            body = json.dumps(doc, indent=1, ensure_ascii=True).encode()
            self._send(200, body, "application/json; charset=utf-8",
                       {"Content-Disposition": f'attachment; filename="agentwall-receipt-{sid[:12]}.json"'})

        # ------------------------------------------------------------ POST
        def do_POST(self) -> None:  # noqa: N802
            if not self._gate():
                return
            origin = self.headers.get("Origin")
            if origin not in dash.origins or not hmac.compare_digest(
                    (self.headers.get("X-AgentWall-CSRF") or "").encode(), dash.csrf.encode()):
                self._json({"error": "cross-origin or missing CSRF token"}, 403)
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(min(n, 65536)) or b"{}") if n else {}
                path = urlsplit(self.path).path
                if m := re.fullmatch(rf"/api/sessions/{SID}/steps/{STEP}/undo", path):
                    if body.get("confirm") is not True:
                        raise ApiError(400, "undo needs {\"confirm\": true}")
                    return self._json(_undo(m[1], m[2]))
                raise ApiError(404, "unknown endpoint")
            except ApiError as exc:
                self._json({"error": str(exc)}, exc.status)
            except Exception as exc:
                self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    return H


def _404(what: str):
    raise ApiError(404, f"no such {what}")


def _diff(st: AuditStore, sid: str, step: str) -> dict[str, Any]:
    from agentwall.snapshots import ops

    try:
        s = ops.locate(st, step, sid)
        d = ops.diff(s, max_bytes=MAX_DIFF)
    except ops.StepError as exc:
        raise ApiError(404, str(exc)) from exc
    return {"session_id": s.session_id, "step": s.step, "event": s.event, "live": d.live, "truncated": d.truncated,
            "files": [{"status": a, "path": b} for a, b in d.files], "diff": d.text}


def _undo(sid: str, step: str) -> dict[str, Any]:
    from agentwall.snapshots import ops
    from agentwall.snapshots.cli import log_undo

    st = AuditStore()
    try:
        s = ops.locate(st, step, sid)
    except ops.StepError as exc:
        raise ApiError(404, str(exc)) from exc
    finally:
        st.close()
    try:
        plan = ops.plan_undo(s)
        if plan.changes:
            ops.apply_undo(plan)
            log_undo(s, plan, via="dashboard")
    except ops.StepError as exc:
        raise ApiError(409, str(exc)) from exc
    return {"step": s.step, "revert_step": plan.safety, "changed": [{"status": a, "path": b} for a, b in plan.changes],
            "noop": not plan.changes}


def _verify(st: AuditStore, sid: str) -> dict[str, Any]:
    from agentwall.receipts import receipt as R

    out: dict[str, Any] = {"chain": st.verify_chain(sid), "receipt": None}
    p = R.auto_path(sid)
    if p.exists():
        try:
            out["receipt"] = R.verify(json.loads(p.read_text()), [], st).to_dict()
        except (OSError, ValueError) as exc:
            out["receipt"] = {"status": "invalid", "checks": [{"name": "file", "status": "fail", "message": str(exc)}]}
    return out
