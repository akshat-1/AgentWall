"""jcode adapter, agent launcher env handling, Claude trusted hook commands."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from agentwall.wrappers.adapters.base import SessionInfo, detect_adapter
from agentwall.wrappers.adapters.jcode import endpoints


def _session(tmp_path):
    rt = tmp_path / "rt"
    rt.mkdir(exist_ok=True)
    return SessionInfo("sid", rt, tmp_path / "ws", str(rt / "ctl.sock"))


def test_jcode_endpoints(tmp_path, monkeypatch):
    j = tmp_path / ".jcode"
    j.mkdir()
    (j / "config.toml").write_text(
        '[providers.omniroute]\nbase_url = "http://localhost:20128/v1"\n'
        '[providers.other]\nbase_url = "https://router.example.net/v1"\n'
        '[[providers.omniroute.models]]\nname = "x"\n')
    monkeypatch.setenv("JCODE_API_BASE", "https://127.0.0.1:9000/v1")
    hosts, local = endpoints(j)
    assert hosts == ["router.example.net"] and local == ["localhost:9000", "localhost:20128"]


def test_jcode_detect_and_prepare(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("JCODE_HOME", str(tmp_path / ".jcode"))
    monkeypatch.delenv("JCODE_API_BASE", raising=False)
    a = detect_adapter(["/home/u/.local/bin/jcode", "run", "hi"])
    assert a.name == "jcode"
    prep = a.prepare(["/home/u/.local/bin/jcode", "run", "hi"], _session(tmp_path))
    assert "JCODE_*" in prep.env_allow and "JCODE_API_KEY" in prep.shell_unset_env
    assert str(tmp_path / ".jcode") in prep.rw_paths and prep.env["JCODE_NO_AUTO_UPDATE"] == "1"
    assert prep.quiet_block_hosts == ["telemetry.jcode.sh"]


def test_agent_launcher_keeps_env(tmp_path):
    from agentwall.policy.engine import EvalContext
    from agentwall.policy.loader import load_policy
    from agentwall.policy.models import Action, ActionType
    from agentwall.session import SessionCore

    cfg = load_policy(tmp_path)
    writer = type("W", (), {"log": lambda *a: None, "update": lambda *a, **k: None})()
    core = SessionCore("s", cfg, EvalContext(config=cfg.config, workspace=tmp_path), writer,
                       shell_unset_env=["JCODE_API_KEY"])
    core.agent_launchers = {"/home/u/.local/bin/jcode"}

    def unset(meta):
        a = Action("agent", ActionType.SHELL, "<script x>", meta={"mode": "script", "depth": 0, **meta})
        return asyncio.run(core.evaluate(a))["unset_env"]

    assert unset({"argv": ["sh", "/home/u/.local/bin/jcode", "run"]}) == []
    assert unset({"argv": ["sh", "/tmp/other.sh"]}) == ["JCODE_API_KEY"]
    assert unset({"argv": ["sh", "/home/u/.local/bin/jcode"], "depth": 1}) == ["JCODE_API_KEY"]


def test_claude_trusted_hook_commands(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook claude"}]}]}}))
    monkeypatch.setenv("HOME", str(home))
    s = _session(tmp_path)
    s.home = Path(home)
    prep = detect_adapter(["/usr/bin/claude"]).prepare(["/usr/bin/claude"], s)
    assert "rtk hook claude" in prep.trusted_commands
    assert any(c.endswith(f"pre --sock {s.sock}") for c in prep.trusted_commands)
    assert "*.datadoghq.com" in prep.quiet_block_hosts
