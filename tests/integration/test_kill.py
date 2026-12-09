"""Phase 1 exit gate: `agentwall kill` terminates the agent, its daemons and MCP servers."""

from __future__ import annotations

import json
import os
import subprocess
import time

import pytest
from conftest import MOCK_AGENT, MOCK_MCP, PY, bwrap_ok, mcp_messages

from agentwall.wrappers import procs


def _wait_for(path, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path) and open(path).read().strip():
            return int(open(path).read().strip())
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {path}")


def _alive(pid: int) -> bool:
    return procs.alive(pid)


def _live_procs_matching(text: str) -> list[tuple[int, str]]:
    """Live (non-zombie) processes whose command line contains ``text`` (portable: uses ps)."""
    out = subprocess.run(["ps", "-axww", "-o", "pid=,stat=,command="], capture_output=True, text=True).stdout
    found = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and not parts[1].startswith("Z") and text in parts[2]:
            found.append((int(parts[0]), parts[2]))
    return found


def test_kill_terminates_agent_daemons_and_mcp(aw):
    daemon_pf = aw.base / "io" / "daemon.pid"
    bg_pf = aw.base / "io" / "bg.pid"
    agent_pf = aw.base / "io" / "agent.pid"
    mcp_pf = aw.base / "io" / "mcp.pid"
    tag = f"{aw.base}-tag"
    steps = [
        {"op": "pidfile", "path": str(agent_pf)},
        {"op": "daemon", "pidfile": str(daemon_pf), "tag": tag},  # setsid + double fork: escapes the pgrp
        {"op": "bg", "pidfile": str(bg_pf), "tag": tag},
        {"op": "mcp", "name": "longrun", "env": {"MOCK_MCP_PIDFILE": str(mcp_pf)},
         "server": [PY, str(MOCK_MCP), tag],
         "messages": mcp_messages([]), "keep_open": 300},
    ]
    script = aw.base / "kill-script.json"
    script.write_text(json.dumps(steps))
    sup = aw.popen("run", "--no-tty", "--preset", "audit", "--", PY, str(MOCK_AGENT), str(script),
                   str(aw.base / "kill.results"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        agent_ns_pid = _wait_for(agent_pf)  # pid inside the sandbox pid-namespace (informational)
        assert agent_ns_pid > 0
        daemon = _wait_for(daemon_pf)
        bg = _wait_for(bg_pf)
        _wait_for(mcp_pf)
        time.sleep(0.5)
        reg = aw.run("kill", check=True)
        assert "killed session" in reg.stdout
        sup.wait(timeout=20)
    finally:
        if sup.poll() is None:
            sup.kill()
    # Supervisor gone and every process it ever had is gone: find them on the host by cmdline.
    assert sup.returncode == 137
    time.sleep(0.3)
    leftovers = _live_procs_matching(str(aw.base))
    assert not leftovers, leftovers
    # pids recorded inside the sandbox are namespace-local; if no pid-ns, check them directly too.
    for pid in (daemon, bg):
        if not _sandboxed_pidns(aw):
            assert not _alive(pid)

    sid = aw.last_session()
    halt = aw.events(sid, action_type="session", target="halt")
    assert halt, "halt must be logged"
    conn_rows = aw.run("audit", "--list", check=True).stdout
    assert "killed" in conn_rows


def _sandboxed_pidns(aw) -> bool:
    rows = aw.events(aw.last_session(), action_type="session", target="start")
    return bool(rows) and rows[0]["detail"].get("sandbox") == "bwrap"


def test_kill_without_sessions_reports(aw):
    p = aw.run("kill")
    assert p.returncode == 1
    assert "no active" in p.stdout


@pytest.mark.parametrize("sandbox", ["bwrap", "none"])
def test_orphans_cleaned_when_agent_exits(aw, sandbox):
    """Agent exits normally but leaves a double-forked daemon: session teardown must reap it.

    bwrap: the pid namespace dies with the agent. none: the subreaper + /proc walk finds it.
    """
    if sandbox == "bwrap" and not bwrap_ok():
        pytest.skip("bwrap unavailable")
    marker = f"orphan-{os.getpid()}-{time.time_ns()}"
    pf = aw.base / "io" / "orphan.pid"
    sleeper = f"{PY} -c 'import os, time; os.setsid(); time.sleep(300)' {marker}"   # no setsid(1) on macOS
    p, res = aw.agent([{"op": "sh", "cmd": f"({sleeper} >/dev/null 2>&1 &) ; true"},
                       {"op": "daemon", "pidfile": str(pf), "tag": marker}], "--preset", "audit",
                      "--sandbox", sandbox)
    assert p.returncode == 0, p.stderr
    time.sleep(0.3)
    survivors = _live_procs_matching(marker)
    assert not survivors, survivors
    if sandbox == "none":
        cleanup = aw.events(aw.last_session(), action_type="session", target="cleanup")
        assert cleanup and len(cleanup[0]["detail"]["pids"]) >= 2
