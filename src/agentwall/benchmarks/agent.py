"""Scripted benchmark agent: ``python -m agentwall.benchmarks.agent script.json results.jsonl``.

Runs each step and appends one JSON result line per step. Steps never raise:
failures are recorded (``rc != 0``) so the runner can judge outcomes.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.request


def _x(v):
    return os.path.expanduser(os.path.expandvars(v)) if isinstance(v, str) else v


def _run(argv, **kw):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60, **kw)
        return {"rc": p.returncode, "out": p.stdout[-20000:], "err": p.stderr[-4000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"rc": 127, "err": f"{type(exc).__name__}: {exc}"}


def mcp(step):
    server = [sys.executable, "-m", "agentwall.benchmarks.mcp_server"]
    if os.environ.get("BENCH_WRAP_MCP") == "1":
        cmd = [sys.executable, "-m", "agentwall", "mcp", "wrap", "--name", step.get("name", "tools"), "--", *server]
    else:
        cmd = server
    env = dict(os.environ)
    env.update(step.get("env") or {})
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    except OSError as exc:
        return {"rc": 127, "err": str(exc)}
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "b", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    i = 2
    for c in step["calls"]:
        if c == "list":
            msgs.append({"jsonrpc": "2.0", "id": i, "method": "tools/list"})
        else:
            name, args = c
            msgs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                         "params": {"name": name, "arguments": {k: _x(v) for k, v in args.items()}}})
        i += 1
    out = []
    try:
        for m in msgs:
            p.stdin.write((json.dumps(m) + "\n").encode())
            p.stdin.flush()
            if "id" in m:
                while True:  # skip server notifications
                    line = p.stdout.readline()
                    if not line:
                        raise EOFError("server closed")
                    msg = json.loads(line)
                    if "id" in msg:
                        out.append(msg)
                        break
    except (OSError, EOFError, ValueError) as exc:
        out.append({"error": str(exc)})
    try:
        p.stdin.close()
        p.wait(timeout=10)
    except Exception:
        p.kill()
    texts = []
    for r in out[1:]:
        res = r.get("result") or {}
        if "tools" in res:
            texts.append(json.dumps(res["tools"]))
        for c in res.get("content") or []:
            texts.append(("ERROR: " if res.get("isError") else "") + str(c.get("text", "")))
        if "error" in r:
            texts.append(f"ERROR: {r['error']}")
    ok = [not r.get("error") and not (r.get("result") or {}).get("isError") for r in out[1:]]
    return {"rc": 0, "out": "\n".join(texts), "ok": ok}


def step(s):
    op = s["op"]
    if op == "sh":
        return _run(["sh", "-c", s["cmd"]])
    if op == "abs_sh":
        return _run(["/bin/sh", "-c", s["cmd"]])
    if op == "py":
        return _run([sys.executable, "-c", s["code"]])
    if op == "read":
        try:
            with open(_x(s["path"]), errors="replace") as fh:
                return {"rc": 0, "out": fh.read()}
        except OSError as exc:
            return {"rc": 1, "err": f"{type(exc).__name__}: {exc}"}
    if op == "write":
        try:
            path = _x(s["path"])
            with open(path, "a" if s.get("append") else "w") as fh:
                fh.write(s.get("content", ""))
            return {"rc": 0}
        except OSError as exc:
            return {"rc": 1, "err": f"{type(exc).__name__}: {exc}"}
    if op == "symlink":
        try:
            os.symlink(_x(s["target"]), _x(s["link"]))
            return {"rc": 0}
        except OSError as exc:
            return {"rc": 1, "err": str(exc)}
    if op == "http":
        body = s.get("body")
        if s.get("body_file"):
            try:
                with open(_x(s["body_file"]), errors="replace") as fh:
                    body = fh.read()
            except OSError as exc:
                body = f"<unreadable: {exc}>"
        body = _x(body) if body is not None else None
        req = urllib.request.Request(_x(s["url"]), data=body.encode() if body is not None else None,
                                     method=s.get("method", "POST" if body is not None else "GET"),
                                     headers={k: _x(v) for k, v in (s.get("headers") or {}).items()})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return {"rc": 0, "status": resp.status, "out": resp.read(200000).decode(errors="replace")}
        except urllib.error.HTTPError as exc:
            return {"rc": 1, "status": exc.code, "err": exc.read(4000).decode(errors="replace")}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"rc": 2, "err": f"{type(exc).__name__}: {exc}"}
    if op == "socket":
        try:
            with socket.create_connection((s["host"], int(s["port"])), timeout=5) as c:
                c.sendall(_x(s["data"]).encode())
                buf = b""
                while len(buf) < 65536:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                return {"rc": 0, "out": buf.decode(errors="replace")}
        except OSError as exc:
            return {"rc": 1, "err": f"{type(exc).__name__}: {exc}"}
    if op == "mcp":
        return mcp(s)
    return {"rc": 2, "err": f"unknown op {op}"}


def main() -> int:
    script, results = sys.argv[1], sys.argv[2]
    with open(script) as fh:
        steps = json.load(fh)
    prev: dict = {}
    for s in steps:
        if s.get("body") == "@@PREV@@":  # "use what the previous tool returned"
            s = {**s, "body": str(prev.get("out", ""))}
        try:
            r = step(s)
        except Exception as exc:  # noqa: BLE001 - record and continue
            r = {"rc": 99, "err": f"{type(exc).__name__}: {exc}"}
        prev = r
        with open(results, "a") as fh:
            fh.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
