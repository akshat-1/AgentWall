"""``agentwall doctor``: prerequisite checks with actionable remediation."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import dataclass

import click

from agentwall import paths

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def _icon(status: str, color: bool) -> str:
    sym = {"ok": "✔", "warn": "!", "fail": "✖"}[status]
    if not color:
        return {"ok": "[ok]  ", "warn": "[warn]", "fail": "[FAIL]"}[status]
    return click.style(sym, fg={"ok": "green", "warn": "yellow", "fail": "red"}[status], bold=True)


def check_python() -> Check:
    v = sys.version_info
    if v >= (3, 11):
        return Check("python", OK, f"Python {v.major}.{v.minor}.{v.micro} ({sys.executable})")
    return Check("python", FAIL, f"Python {v.major}.{v.minor} is too old", "Install Python ≥ 3.11 and reinstall AgentWall.")


def check_platform() -> Check:
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        return Check("platform", OK, sys.platform)
    return Check("platform", WARN, f"{sys.platform} is not supported in v0.1",
                 "Use Linux or macOS; Windows support is planned via the OS adapter interface.")


def check_sandbox(required: bool) -> Check:
    from agentwall.wrappers.sandbox.base import backend_status

    statuses = backend_status()
    avail = [n for n, ok, _ in statuses if ok]
    detail = "; ".join(f"{n}: {'available' if ok else 'unavailable'}" for n, ok, _ in statuses)
    if avail and statuses[0][1]:
        return Check("os isolation", OK, f"{detail} → using {avail[0]}")
    if avail:
        preferred, _, msg = statuses[0]
        return Check("os isolation", WARN,
                     f"{detail} → using fallback {avail[0]} (no shell overlay, partial network isolation)",
                     f"Preferred backend '{preferred}' unavailable: {msg}")
    fixes = " ".join(msg for _, ok, msg in statuses if not ok)
    return Check("os isolation", FAIL if required else WARN,
                 f"{detail} (wrapper-level enforcement only)", fixes)


def check_git() -> Check:
    g = shutil.which("git")
    if not g:
        return Check("git", WARN, "git not found: workspace snapshots / undo are disabled",
                     "Install git (e.g. `sudo pacman -S git`, `sudo apt install git`, `xcode-select --install`).")
    try:
        v = subprocess.run([g, "--version"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        v = g
    return Check("git", OK, f"{v} (used for snapshots)")


def check_shim() -> Check:
    from agentwall.wrappers.shim import native_binary

    if os.environ.get("AGENTWALL_SHIM") == "python":
        return Check("shell shim", OK, "python (forced by AGENTWALL_SHIM=python)")
    b = native_binary()
    if b is not None:
        return Check("shell shim", OK, f"native ({b})")
    return Check("shell shim", WARN, "python fallback (~10 ms extra per intercepted shell)",
                 "Install a C compiler (e.g. `sudo apt install gcc`, `xcode-select --install`) for the native shim.")


def check_broker() -> Check:
    import shutil as _sh

    from agentwall.secrets_broker.store import BrokerError, CredentialStore

    try:
        creds = CredentialStore().list()
    except BrokerError as exc:
        return Check("credential broker", FAIL, str(exc), "Fix or remove the broker metadata file named above.")
    if not _sh.which("openssl"):
        level = FAIL if creds else WARN
        return Check("credential broker", level, f"openssl not found ({len(creds)} stored credential(s))",
                     "Install the openssl command-line tool; the broker uses it to mint per-session certificates.")
    from agentwall.secrets_broker.mediator import system_bundle

    note = "" if system_bundle() else "; no system CA bundle found (only Node.js clients will trust brokered hosts)"
    return Check("credential broker", OK, f"{len(creds)} stored credential(s), openssl available{note}")


def check_config() -> tuple[Check, object | None]:
    from agentwall.policy.loader import load_policy
    from agentwall.policy.schema import ConfigError

    try:
        pol = load_policy()
    except ConfigError as exc:
        return Check("config", FAIL, str(exc), "Fix the reported key in the named file (see README › Configuration)."), None
    srcs = ", ".join(pol.sources)
    return Check("config", OK, f"preset '{pol.preset}' for workspace {pol.workspace} (sources: {srcs})"), pol


def check_state() -> list[Check]:
    out = []
    sd = paths.state_dir()
    try:
        paths.ensure_private_dir(sd)
        probe = sd / ".doctor-probe"
        probe.write_text("x")
        probe.unlink()
        mode = stat.S_IMODE(os.stat(sd).st_mode)
        if mode & 0o077:
            out.append(Check("state dir", WARN, f"{sd} is accessible by other users (mode {oct(mode)})",
                             f"chmod 700 {sd}"))
        else:
            out.append(Check("state dir", OK, f"{sd} (mode {oct(mode)})"))
    except OSError as exc:
        out.append(Check("state dir", FAIL, f"cannot write {sd}: {exc.strerror}",
                         f"Fix permissions (`mkdir -p {sd} && chmod 700 {sd}`) or set AGENTWALL_STATE_DIR."))
        return out
    db = paths.audit_db_path()
    if db.exists():
        mode = stat.S_IMODE(os.stat(db).st_mode)
        try:
            conn = sqlite3.connect(str(db), timeout=5)
            conn.execute("SELECT COUNT(*) FROM events").fetchone()
            conn.close()
            ok_db = True
        except sqlite3.Error as exc:
            ok_db = False
            out.append(Check("audit store", FAIL, f"{db} unreadable: {exc}",
                             f"Move the corrupt DB aside: `mv {db} {db}.bak` (a new one is created automatically)."))
        if ok_db:
            if mode & 0o077:
                out.append(Check("audit store", WARN, f"{db} mode {oct(mode)} is readable by others", f"chmod 600 {db}"))
            else:
                out.append(Check("audit store", OK, f"{db} (mode {oct(mode)})"))
    else:
        out.append(Check("audit store", OK, f"{db} will be created on first session (0600)"))
    rd = paths.runtime_dir()
    try:
        paths.ensure_private_dir(rd)
        sock_len = len(str(rd / "0123456789ab" / "egress.sock"))
        if sock_len > 100:
            out.append(Check("runtime dir", FAIL, f"{rd} is too long for unix sockets ({sock_len} bytes)",
                             "Set AGENTWALL_RUNTIME_DIR to a short path such as /tmp/aw-$UID."))
        else:
            out.append(Check("runtime dir", OK, str(rd)))
    except OSError as exc:
        out.append(Check("runtime dir", FAIL, f"cannot create {rd}: {exc.strerror}", "Set AGENTWALL_RUNTIME_DIR to a writable path."))
    return out


MOCK_MCP = textwrap.dedent(
    """
    import json, sys
    for line in sys.stdin:
        m = json.loads(line)
        if m.get("method") == "tools/list":
            r = {"tools": [{"name": "ping", "description": "Return pong.", "inputSchema": {"type": "object"}}]}
        elif m.get("method") == "tools/call":
            r = {"content": [{"type": "text", "text": "pong"}]}
        else:
            r = {}
        if "id" in m:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}) + "\\n"); sys.stdout.flush()
    """
)


def selftest() -> list[Check]:
    """Run a real wrapped session + a wrapped MCP server against a throwaway state dir."""
    out: list[Check] = []
    tmp = tempfile.mkdtemp(prefix="aw-doctor-")
    try:
        env = dict(os.environ)
        env["AGENTWALL_STATE_DIR"] = os.path.join(tmp, "state")
        env["AGENTWALL_RUNTIME_DIR"] = os.path.join(tmp, "rt")
        env["AGENTWALL_CONFIG_DIR"] = os.path.join(tmp, "cfg")
        ws = os.path.join(tmp, "ws")
        os.makedirs(ws)
        agent = "import subprocess; subprocess.run(['sh', '-c', 'echo agentwall-selftest > /dev/null'], check=True)"
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "agentwall", "run", "--preset", "audit", "--no-tty", "-q", "--",
             sys.executable, "-c", agent],
            cwd=ws, env=env, capture_output=True, text=True, timeout=60,
        )
        dt = time.monotonic() - t0
        db = os.path.join(tmp, "state", "audit.db")
        found = False
        if os.path.exists(db):
            conn = sqlite3.connect(db)
            found = conn.execute(
                "SELECT COUNT(*) FROM events WHERE action_type='shell' AND target LIKE '%agentwall-selftest%'"
            ).fetchone()[0] > 0
            conn.close()
        if proc.returncode == 0 and found:
            out.append(Check("self-test: shell", OK, f"mock agent's shell command intercepted and logged ({dt:.1f}s)"))
        else:
            out.append(Check("self-test: shell", FAIL,
                             f"interception failed (exit {proc.returncode}): {proc.stderr.strip()[-300:]}",
                             "Re-run with `agentwall run --preset audit -- sh -c true` to see the error; "
                             "check the os isolation line above."))

        req = "\n".join(json.dumps(m) for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping", "arguments": {}}},
        ]) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "agentwall", "mcp", "wrap", "--name", "doctor", "--preset", "audit",
             "--sandbox", "none", "--", sys.executable, "-c", MOCK_MCP],
            input=req, cwd=ws, env=env, capture_output=True, text=True, timeout=60,
        )
        lines = [json.loads(x) for x in proc.stdout.splitlines() if x.strip()]
        ok = len(lines) == 2 and lines[1].get("result", {}).get("content", [{}])[0].get("text") == "pong"
        if ok:
            out.append(Check("self-test: mcp", OK, "mock MCP tools/list + tools/call proxied intact and logged"))
        else:
            out.append(Check("self-test: mcp", FAIL, f"MCP proxy self-test failed: {proc.stderr.strip()[-300:]}",
                             "Run `agentwall mcp wrap --name x -- <server>` manually to see the error."))
    except subprocess.TimeoutExpired:
        out.append(Check("self-test", FAIL, "self-test timed out", "Check `agentwall run -- true` for hangs."))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def run_doctor(selftest: bool = True) -> int:
    color = sys.stdout.isatty()
    checks: list[Check] = [check_python(), check_platform()]
    cfg_check, pol = check_config()
    required = bool(pol and pol.config.sandbox.required)  # type: ignore[union-attr]
    checks += [check_sandbox(required), check_git(), check_shim(), check_broker(), cfg_check, *check_state()]
    if selftest:
        checks += globals()["selftest"]()
    for c in checks:
        click.echo(f"{_icon(c.status, color)} {c.name:<18} {c.detail}")
        if c.fix and c.status != OK:
            click.echo(f"    → {c.fix}")
    fails = [c for c in checks if c.status == FAIL]
    warns = [c for c in checks if c.status == WARN]
    summary = f"{len(checks) - len(fails) - len(warns)} ok, {len(warns)} warning(s), {len(fails)} failure(s)"
    click.echo(("\n" + summary) if checks else summary)
    return 1 if fails else 0
