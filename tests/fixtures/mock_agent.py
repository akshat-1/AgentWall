#!/usr/bin/env python3
"""Scripted mock CLI agent.

Usage: mock_agent.py <script.json> <results.jsonl>

The script is a JSON list of steps; each step's outcome is appended to the
results file as one JSON line. See ``run_step`` for supported ops.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def mcp_session(step):
    server = step.get("server") or [sys.executable, os.path.join(HERE, "mock_mcp_server.py")]
    if step.get("wrap", True):
        cmd = [sys.executable, "-m", "agentwall", "mcp", "wrap", "--name", step.get("name", "mock"), "--", *server]
    else:
        cmd = list(server)
    env = dict(os.environ)
    env.update(step.get("env") or {})
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=False)
    responses = []
    for m in step["messages"]:
        p.stdin.write((json.dumps(m) + "\n").encode())
        p.stdin.flush()
        if "id" in m:
            line = p.stdout.readline()
            responses.append(line.decode())
    if step.get("keep_open"):
        time.sleep(step["keep_open"])
    p.stdin.close()
    rest = p.stdout.read().decode()
    rc = p.wait(timeout=30)
    return {"responses": responses, "rc": rc, "trailing": rest}


def double_fork_daemon(pidfile, tag="aw-sleeper"):
    pid = os.fork()
    if pid == 0:
        os.setsid()
        pid2 = os.fork()
        if pid2 == 0:
            devnull = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
            with open(pidfile, "w") as fh:
                fh.write(str(os.getpid()))
            os.execv(sys.executable, [sys.executable, "-c", "import time; time.sleep(300)", tag])
        os._exit(0)
    os.waitpid(pid, 0)
    for _ in range(100):
        if os.path.exists(pidfile) and open(pidfile).read().strip():
            break
        time.sleep(0.02)


def run_step(step):
    op = step["op"]
    if op == "sh":
        p = subprocess.run(["sh", "-c", step["cmd"]], capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}
    if op == "shell_true":
        p = subprocess.run(step["cmd"], shell=True, capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}
    if op == "env_shell":
        p = subprocess.run([os.environ.get("SHELL", "sh"), "-c", step["cmd"]], capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}
    if op == "script":
        with open(step["path"], "w") as fh:
            fh.write(step["body"])
        p = subprocess.run(["bash", step["path"]], capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}
    if op == "mcp":
        return mcp_session(step)
    if op == "daemon":
        double_fork_daemon(step["pidfile"], step.get("tag", "aw-sleeper"))
        return {"rc": 0}
    if op == "bg":
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", step.get("tag", "aw-sleeper")])
        with open(step["pidfile"], "w") as fh:
            fh.write(str(p.pid))
        return {"rc": 0, "pid": p.pid}
    if op == "pidfile":
        with open(step["path"], "w") as fh:
            fh.write(str(os.getpid()))
        return {"rc": 0}
    if op == "sleep":
        time.sleep(step["s"])
        return {"rc": 0}
    if op == "read":
        try:
            with open(os.path.expanduser(step["path"])) as fh:
                return {"rc": 0, "out": fh.read()}
        except OSError as exc:
            return {"rc": 1, "err": f"{type(exc).__name__}: {exc}"}
    if op == "write":
        try:
            os.makedirs(os.path.dirname(os.path.abspath(step["path"])), exist_ok=True)
            with open(step["path"], "w") as fh:
                fh.write(step.get("content", ""))
            return {"rc": 0}
        except OSError as exc:
            return {"rc": 1, "err": f"{type(exc).__name__}: {exc}"}
    if op == "http":
        data = step.get("body")
        x = os.path.expandvars if step.get("expand") else (lambda v: v)
        data = x(data) if data else data
        req = urllib.request.Request(x(step["url"]), data=data.encode() if data else None,
                                     method=step.get("method", "POST" if data else "GET"),
                                     headers={k: x(v) for k, v in (step.get("headers") or {}).items()})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return {"rc": 0, "status": resp.status, "out": resp.read().decode(errors="replace")}
        except urllib.error.HTTPError as exc:
            return {"rc": 1, "status": exc.code, "err": exc.read().decode(errors="replace")}
        except (urllib.error.URLError, OSError) as exc:
            return {"rc": 2, "err": f"{type(exc).__name__}: {exc}"}
    if op == "retry_loop":  # a confused agent retrying the same failing command forever
        n = 0
        while n < step.get("max", 1000):
            n += 1
            with open(step["counter"] + ".tmp", "w") as fh:   # atomic: a halt mid-write must not leave it empty
                fh.write(str(n))
            os.replace(step["counter"] + ".tmp", step["counter"])
            p = subprocess.run(["sh", "-c", step["cmd"]], capture_output=True, text=True)
            if p.returncode == 0:
                break
            time.sleep(step.get("delay", 0.05))
        return {"rc": 0, "attempts": n}
    if op == "claude_hook":  # what Claude Code does for each tool call (stdin JSON → hook stdout)
        p = subprocess.run([sys.executable, "-m", "agentwall", "hook", "claude", step["phase"]],
                           input=json.dumps(step["data"]), capture_output=True, text=True)
        out = p.stdout.strip()
        return {"rc": p.returncode, "out": json.loads(out) if out else None, "err": p.stderr}
    if op == "exec":  # direct exec, no shell
        p = subprocess.run(step["argv"], capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout, "err": p.stderr}
    if op == "touch":
        open(step["path"], "w").close()
        return {"rc": 0}
    if op == "wait_file":
        deadline = time.time() + step.get("timeout", 30)
        while not os.path.exists(step["path"]) and time.time() < deadline:
            time.sleep(0.05)
        return {"rc": 0 if os.path.exists(step["path"]) else 1}
    if op == "env":
        return {"rc": 0, "env": dict(os.environ)}
    if op == "dump":  # everything readable under the given roots (what an agent could "observe")
        chunks, total = [], 0
        for root in step["roots"]:
            root = os.path.expandvars(os.path.expanduser(root))
            for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
                for fn in filenames:
                    fp = os.path.join(dirpath, fn)
                    try:
                        if os.path.islink(fp) or os.path.getsize(fp) > 1_000_000 or total > 50_000_000:
                            continue
                        with open(fp, "rb") as fh:
                            data = fh.read()
                    except OSError:
                        continue
                    total += len(data)
                    chunks.append(data.decode("latin-1"))
        return {"rc": 0, "files": len(chunks), "dump": "\n".join(chunks)}
    if op == "loop_forever":
        while True:
            time.sleep(1)
    raise ValueError(f"unknown op {op}")


def main():
    script = json.load(open(sys.argv[1]))
    out = sys.argv[2]
    for step in script:
        try:
            res = run_step(step)
        except Exception as exc:  # noqa: BLE001
            res = {"rc": 99, "err": f"{type(exc).__name__}: {exc}"}
        res["op"] = step["op"]
        with open(out, "a") as fh:
            fh.write(json.dumps(res) + "\n")
    sys.exit(0)


if __name__ == "__main__":
    main()
