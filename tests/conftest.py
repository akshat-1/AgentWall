"""Shared test helpers: isolated AgentWall state dirs, CLI runner, audit queries."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
MOCK_AGENT = FIXTURES / "mock_agent.py"
MOCK_MCP = FIXTURES / "mock_mcp_server.py"
PY = sys.executable


def bwrap_ok() -> bool:
    from agentwall.wrappers.sandbox.linux_bwrap import BwrapSandbox

    return BwrapSandbox().available()[0]


@dataclass
class AW:
    base: Path
    home: Path
    ws: Path
    env: dict

    @property
    def db(self) -> Path:
        return self.base / "state" / "audit.db"

    def run(self, *args, input=None, timeout=90, cwd=None, env=None, check=False) -> subprocess.CompletedProcess:
        e = dict(self.env)
        if env:
            e.update(env)
        p = subprocess.run([PY, "-m", "agentwall", *args], cwd=cwd or self.ws, env=e, input=input,
                           capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise AssertionError(f"agentwall {args} failed rc={p.returncode}\nstdout:{p.stdout}\nstderr:{p.stderr}")
        return p

    def popen(self, *args, cwd=None, env=None, **kw) -> subprocess.Popen:
        e = dict(self.env)
        if env:
            e.update(env)
        return subprocess.Popen([PY, "-m", "agentwall", *args], cwd=cwd or self.ws, env=e, **kw)

    def agent(self, steps: list[dict], *run_args: str, timeout=120, env=None) -> tuple[subprocess.CompletedProcess, list[dict]]:
        io = self.base / "io"  # sibling of home/ws: writable via sandbox.extra_rw (see fixture)
        script = io / f"script-{len(list(io.glob('script-*')))}.json"
        results = script.with_suffix(".results.jsonl")
        script.write_text(json.dumps(steps))
        p = self.run("run", "--no-tty", *run_args, "--", PY, str(MOCK_AGENT), str(script), str(results),
                     timeout=timeout, env=env)
        res = [json.loads(x) for x in results.read_text().splitlines()] if results.exists() else []
        return p, res

    def events(self, session_id: str | None = None, **where) -> list[dict]:
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        sql = "SELECT * FROM events WHERE 1=1"
        args: list = []
        if session_id:
            sql += " AND session_id=?"
            args.append(session_id)
        for k, v in where.items():
            sql += f" AND {k}=?"
            args.append(v)
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY seq", args)]
        conn.close()
        for r in rows:
            r["detail"] = json.loads(r["detail_json"]) if r.get("detail_json") else {}
        return rows

    def last_session(self, kind: str = "run") -> str:
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT session_id FROM sessions WHERE kind=? ORDER BY started DESC LIMIT 1", (kind,)).fetchone()
        conn.close()
        assert row, "no session recorded"
        return row[0]


@pytest.fixture
def aw(tmp_path_factory) -> AW:
    # Short base path: AF_UNIX socket paths are limited to ~104 bytes.
    base = Path(tempfile.mkdtemp(prefix="aw-", dir="/tmp"))
    home = base / "home"
    ws = base / "ws"
    for d in (home, ws, base / "state", base / "rt", base / "cfg", base / "io"):
        d.mkdir(parents=True)
    # The sandbox gets a private /tmp: let mock agents write their results / pidfiles.
    (base / "cfg" / "config.yaml").write_text(f"sandbox:\n  extra_rw: ['{base / 'io'}']\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTWALL_")}
    env.update({
        "AGENTWALL_STATE_DIR": str(base / "state"),
        "AGENTWALL_RUNTIME_DIR": str(base / "rt"),
        "AGENTWALL_CONFIG_DIR": str(base / "cfg"),
        "PYTHONPATH": str(ROOT / "src"),
    })
    yield AW(base=base, home=home, ws=ws, env=env)
    shutil.rmtree(base, ignore_errors=True)


def mcp_messages(calls: list[tuple[str, dict]], start_id: int = 1) -> list[dict]:
    msgs: list[dict] = [
        {"jsonrpc": "2.0", "id": start_id, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": start_id + 1, "method": "tools/list"},
    ]
    i = start_id + 2
    for name, args in calls:
        msgs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}})
        i += 1
    return msgs


# AgentWall's runtime (unix control sockets, PTYs, OS sandboxes, POSIX perms/paths) supports Linux and
# macOS only; on Windows just the portable parts (policy loading, packs, ci-check, receipts) are tested.
POSIX_ONLY = (
    "tests/integration/",
    "tests/unit/test_shim.py",
    "tests/unit/test_sandbox.py",
    "tests/unit/test_tamper.py",
    "tests/unit/test_guards.py::test_fs_",
    "tests/unit/test_adapters_extra.py::test_claude_trusted_hook_commands",
    "tests/unit/test_broker_units.py::test_file_backend_roundtrip_and_tamper",
    "tests/unit/test_broker_units.py::test_secret_tool_backend_with_fake_cli",
    "tests/unit/test_core_units.py::test_audit_store_roundtrip_and_filters",
    "tests/unit/test_core_units.py::test_descendants_and_kill_tree",
    "tests/unit/test_core_units.py::test_kill_tree_refuses_pid_0_and_1",
    "tests/unit/test_policy_packs.py::test_snippets",
    "tests/unit/test_receipts.py::test_trust_and_key_handling",
)


def pytest_collection_modifyitems(config, items):
    if os.name != "nt":
        return
    skip = pytest.mark.skip(reason="POSIX-only (AgentWall runtime supports Linux/macOS)")
    for item in items:
        if item.nodeid.replace("\\", "/").startswith(POSIX_ONLY):
            item.add_marker(skip)
