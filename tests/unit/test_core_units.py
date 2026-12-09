"""Unit tests: shim argv parsing, approval scopes, audit store, process tree helpers, adapters."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from agentwall.approvals.cache import AllowCache, scope_key, shell_scope
from agentwall.audit.schema import AuditEvent
from agentwall.audit.store import AuditStore, AuditWriter
from agentwall.policy.models import Action, ActionType
from agentwall.wrappers import procs
from agentwall.wrappers.shim import parse_shell_argv


@pytest.mark.parametrize("argv,expected", [
    (["-c", "echo hi"], ("c", "echo hi")),
    (["-lc", "echo hi"], ("c", "echo hi")),
    (["-c", "-l", "echo hi"], ("c", "echo hi")),
    (["-e", "-c", "ls", "arg0", "a1"], ("c", "ls")),
    (["-o", "pipefail", "-c", "x | y"], ("c", "x | y")),
    (["--norc", "-c", "true"], ("c", "true")),
    (["script.sh", "a"], ("script", "script.sh")),
    (["-x", "script.sh"], ("script", "script.sh")),
    ([], ("stdin", None)),
    (["-i"], ("stdin", None)),
])
def test_parse_shell_argv(argv, expected):
    mode, cmd, _ = parse_shell_argv(argv)
    assert (mode, cmd) == expected


@pytest.mark.parametrize("cmd,scope", [
    ("git push origin main", "git push"),
    ("sudo npm install left-pad", "npm install"),
    ("FOO=1 BAR=2 curl https://x.io", "curl"),
    ("/usr/bin/python3 -m pytest", "python3"),
    ("ls -la && rm -rf /", "ls"),
])
def test_shell_scope(cmd, scope):
    assert shell_scope(cmd) == scope


def test_allow_cache_scoped():
    c = AllowCache()
    a = Action("agent", ActionType.NETWORK, "https://api.example.com/v1/x")
    c.add_session(a)
    assert c.allows(Action("agent", ActionType.NETWORK, "https://api.example.com/other"))
    assert not c.allows(Action("agent", ActionType.NETWORK, "https://evil.example.com/"))
    assert not c.allows(Action("mcp:x", ActionType.NETWORK, "https://api.example.com/"))
    assert scope_key(a) == "agent|network|api.example.com:443"


def test_recent_approval_is_single_use():
    c = AllowCache()
    c.add_recent(Action("agent", ActionType.SHELL, "curl https://x"))
    wrapper = Action("agent", ActionType.SHELL, "source s.sh && eval 'curl https://x' < /dev/null")
    assert c.recent_covers(wrapper)
    assert not c.recent_covers(wrapper)  # consumed


def test_audit_store_roundtrip_and_filters(tmp_path):
    store = AuditStore(tmp_path / "a.db")
    assert oct(os.stat(tmp_path / "a.db").st_mode & 0o777) == "0o600"
    w = AuditWriter(store)
    w.session("s1", preset="balanced", kind="run", status="active")
    for i, dec in enumerate(["AUTO_ALLOW", "AUTO_BLOCK", "PROMPT_HUMAN"]):
        w.log(AuditEvent(session_id="s1", actor="mcp:gh" if i == 2 else "agent", action_type="shell",
                         target=f"cmd{i}", decision=dec, rule_id="r", detail={"i": i}))
    w.flush()
    ev = w.store.query(session_id="s1")
    w.update(ev[0].event_id, snapshot_ref="3", detail={"exit_code": 0})
    w.session("s1", status="ended", exit_code=0)
    w.close()
    r = AuditStore(tmp_path / "a.db", readonly=True)
    assert [e.target for e in r.query(session_id="s1")] == ["cmd0", "cmd1", "cmd2"]
    assert [e.target for e in r.query(decisions=["AUTO_BLOCK"])] == ["cmd1"]
    assert [e.target for e in r.query(actor="mcp:*")] == ["cmd2"]
    assert r.get_event(ev[0].event_id).snapshot_ref == "3"
    assert r.get_event(ev[0].event_id).detail == {"i": 0, "exit_code": 0}
    s = r.sessions()[0]
    assert s["status"] == "ended" and s["events"] == 3 and s["blocked"] == 1 and s["prompted"] == 1
    assert [e.target for e in r.query(session_id="s1", limit=2)] == ["cmd1", "cmd2"]


def test_descendants_and_kill_tree():
    p = subprocess.Popen([sys.executable, "-c",
                          "import subprocess,time; subprocess.Popen(['sleep','30']); time.sleep(30)"])
    time.sleep(0.3)
    kids = procs.descendants(os.getpid())
    assert p.pid in kids and len(procs.descendants(p.pid)) == 1
    killed = procs.kill_tree(p.pid, extra_pids=[p.pid], grace=0.5)
    p.wait(timeout=5)
    assert p.pid in killed and not procs.descendants(p.pid)


def test_kill_tree_refuses_pid_0_and_1():
    assert procs.kill_tree(0, extra_pids=[1], emergency=True) == []
    assert procs.kill_tree(1, grace=0.1) == []


def test_claude_adapter_wraps_mcp_and_injects_hooks(tmp_path, monkeypatch):
    from agentwall.wrappers.adapters.base import SessionInfo, detect_adapter

    home = tmp_path / "home"
    ws = tmp_path / "ws"
    (home).mkdir()
    ws.mkdir()
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"gh": {"command": "npx", "args": ["-y", "gh-mcp"]}},
        "projects": {str(ws): {"mcpServers": {"local": {"command": "python3", "args": ["srv.py"]}}}},
    }))
    (ws / ".mcp.json").write_text(json.dumps({"mcpServers": {"web": {"type": "http", "url": "https://x"}}}))
    info = SessionInfo("sid", tmp_path, ws, "/tmp/ctl.sock", home=home)
    ad = detect_adapter(["claude", "-p", "hi", "--mcp-config", str(ws / ".mcp.json")])
    assert ad.name == "claude"
    prep = ad.prepare(["/usr/bin/claude", "-p", "hi"], info)
    assert prep.argv[1:3] == ["--settings", str(tmp_path / "claude-settings.json")]
    assert "--strict-mcp-config" in prep.argv
    cfg = json.loads((tmp_path / "claude-mcp.json").read_text())["mcpServers"]
    assert cfg["gh"]["args"][-4:] == ["--", "npx", "-y", "gh-mcp"] and "wrap" in cfg["gh"]["args"]
    assert cfg["web"] == {"type": "http", "url": "https://x"}  # HTTP servers passed through
    assert sorted(prep.wrapped_mcp) == ["gh", "local"]
    hooks = json.loads((tmp_path / "claude-settings.json").read_text())["hooks"]
    assert "hook claude pre" in hooks["PreToolUse"][0]["hooks"][0]["command"]
    assert "ANTHROPIC_API_KEY" in prep.shell_unset_env


def test_codex_and_gemini_adapters(tmp_path, monkeypatch):
    from agentwall.wrappers.adapters.base import SessionInfo, detect_adapter

    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".gemini").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text('[mcp_servers.fs]\ncommand = "node"\nargs = ["fs.js"]\n')
    (home / ".gemini" / "settings.json").write_text(json.dumps({"mcpServers": {"g": {"command": "uvx", "args": ["g"]}}}))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    info = SessionInfo("sid", tmp_path, tmp_path, "/tmp/s", home=home)
    codex = detect_adapter(["codex"]).prepare(["/bin/codex", "exec", "x"], info)
    assert codex.argv[0] == "/bin/codex" and codex.argv[-2:] == ["exec", "x"]
    assert any(a.startswith("mcp_servers.fs.args=") and "wrap" in a for a in codex.argv)
    gem = detect_adapter(["gemini"]).prepare(["gemini"], info)
    sys_settings = json.loads(open(gem.env["GEMINI_CLI_SYSTEM_SETTINGS_PATH"]).read())
    assert "wrap" in sys_settings["mcpServers"]["g"]["args"]
    assert detect_adapter(["my-agent"]).name == "generic"


def test_env_tagged_parses_macos_ps(monkeypatch):
    import subprocess as sp

    from agentwall.wrappers import procs as P

    out = ("  101 S    /usr/bin/python3 -c x PATH=/bin AGENTWALL_SESSION=abc HOME=/h\n"
           "  102 Ss   sleep 300 AGENTWALL_SESSION=abc\n"
           "  103 Z    <defunct>\n"
           "  104 S    sleep 1 AGENTWALL_SESSION=abcd HOME=/h\n"           # different session (prefix)
           "  105 S    echo AGENTWALL_SESSION=abc-not HOME=/h\n")
    monkeypatch.setattr(P, "IS_MAC", True)
    monkeypatch.setattr(P.subprocess, "run", lambda *a, **k: sp.CompletedProcess(a, 0, stdout=out))
    assert P.env_tagged("AGENTWALL_SESSION", "abc") == [101, 102]
    assert P.env_tagged("AGENTWALL_SESSION", "") == []
    monkeypatch.setattr(P, "IS_MAC", False)
    assert P.env_tagged("AGENTWALL_SESSION", "abc") == []
