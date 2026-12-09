"""Phase 1 exit gate: audit-mode wrapping logs 100% of shell + MCP tool calls, protocol intact."""

from __future__ import annotations

import json
import sys
from datetime import datetime

from conftest import MOCK_MCP, PY, mcp_messages

MARKERS = [f"aw-marker-{i}" for i in range(6)]


def test_audit_mode_logs_every_shell_and_mcp_call(aw):
    calls = [("echo", {"text": "hello"}), ("echo", {"text": "ünïcödé ✓"}), ("read_file", {"path": str(aw.ws / "f.txt")})]
    (aw.ws / "f.txt").write_text("file-content\n")
    steps = [
        {"op": "sh", "cmd": f"echo {MARKERS[0]}"},
        {"op": "shell_true", "cmd": f"echo {MARKERS[1]}"},            # /bin/sh via absolute path
        {"op": "env_shell", "cmd": f"echo {MARKERS[2]}"},             # $SHELL -c
        {"op": "sh", "cmd": f"bash -c 'echo {MARKERS[3]}'"},          # nested shell
        {"op": "script", "path": str(aw.ws / "s.sh"), "body": f"echo {MARKERS[4]}\nsh -c 'echo {MARKERS[5]}'\n"},
        {"op": "mcp", "name": "mock", "messages": mcp_messages(calls)},
        {"op": "mcp", "name": "mock", "wrap": False, "messages": mcp_messages(calls)},  # unwrapped baseline
    ]
    t_start = datetime.now().astimezone()
    p, res = aw.agent(steps, "--preset", "audit")
    t_end = datetime.now().astimezone()
    assert p.returncode == 0, p.stderr
    assert all(r["rc"] == 0 for r in res), res
    for i, m in enumerate(MARKERS[:4]):
        assert m in res[i]["out"]

    sid = aw.last_session()
    shell = aw.events(sid, action_type="shell")
    targets = [e["target"] for e in shell]
    # Every marker command was intercepted (nested and script-internal shells included). On macOS an
    # absolute /bin/sh cannot be redirected to the shim (no bind mounts under Seatbelt): known gap.
    expected = MARKERS[:4] + MARKERS[5:]
    if sys.platform == "darwin":
        expected.remove(MARKERS[1])
    for m in expected:
        assert any(m in t for t in targets), (m, targets)
    # The script file itself is one shell invocation; its body is captured in the audit payload.
    script_ev = [e for e in shell if e["target"].startswith("<script ")]
    assert script_ev and MARKERS[4] in script_ev[0]["detail"]["payload"]
    assert all(e["decision"] == "AUTO_ALLOW" for e in shell)

    # MCP: tools/list + every tools/call logged, attributed to the server.
    mcp = aw.events(sid, action_type="mcp_call")
    tool_calls = [e for e in mcp if not e["target"].startswith("tools/list")]
    assert [e["target"] for e in tool_calls] == [c[0] for c in calls]
    assert all(e["actor"] == "mcp:mock" for e in mcp)
    assert any(e["target"] == "tools/list" for e in mcp)
    assert all(e["detail"].get("exit_code", "x") is None or "result" in e["detail"] for e in tool_calls)

    # Zero broken protocol messages: wrapped responses are byte-identical to the unwrapped run.
    wrapped, raw = res[5]["responses"], res[6]["responses"]
    assert len(wrapped) == len(raw) == 2 + len(calls)
    assert wrapped == raw
    for line in wrapped:
        json.loads(line)

    # Accurate, monotonic timestamps inside the run window.
    evs = aw.events(sid)
    ts = [datetime.fromisoformat(e["timestamp"]) for e in evs]
    assert ts == sorted(ts)
    assert t_start <= ts[0] and ts[-1] <= t_end
    for e in evs:
        assert set(["event_id", "session_id", "timestamp", "actor", "action_type", "target", "decision",
                    "rule_id", "taint_state", "snapshot_ref", "latency_ms"]) <= set(e)


def test_audit_cli_filters(aw):
    calls = [("echo", {"text": "x"})]
    p, _ = aw.agent([{"op": "sh", "cmd": "true"}, {"op": "mcp", "name": "srv1", "messages": mcp_messages(calls)}],
                    "--preset", "audit")
    assert p.returncode == 0, p.stderr
    out = aw.run("audit", "--type", "shell", check=True).stdout
    assert "true" in out and "mcp:srv1" not in out
    out = aw.run("audit", "--mcp", "srv1", check=True).stdout
    assert "mcp:srv1" in out and " shell " not in out.split("\n", 1)[1]  # no shell-type rows
    out = aw.run("audit", "--blocked", check=True).stdout
    assert "(no matching events)" in out
    lines = aw.run("audit", "--json", check=True).stdout.splitlines()
    assert all(json.loads(x)["session_id"] for x in lines)
    listing = aw.run("audit", "--list", check=True).stdout
    assert aw.last_session() in listing


def test_standalone_mcp_wrap_byte_identical(aw):
    msgs = mcp_messages([("echo", {"text": "a\"b\\c"}), ("nope", {})])
    req = "".join(json.dumps(m) + "\n" for m in msgs) + "this is not json\n"
    wrapped = aw.run("mcp", "wrap", "--name", "solo", "--preset", "audit", "--sandbox", "none", "--", PY, str(MOCK_MCP),
                     input=req, check=True)
    import subprocess

    raw = subprocess.run([PY, str(MOCK_MCP)], input="".join(json.dumps(m) + "\n" for m in msgs),
                         capture_output=True, text=True)
    assert wrapped.stdout == raw.stdout
    sid = aw.last_session(kind="mcp")
    names = [e["target"] for e in aw.events(sid, action_type="mcp_call")]
    # Pipelined input: tools/list is logged when its *response* arrives, calls when requested.
    assert [n for n in names if not n.startswith("tools/list")] == ["echo", "nope"]
    assert names.count("tools/list") == 1
