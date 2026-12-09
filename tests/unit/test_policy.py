"""Policy loader, presets, schema validation and engine fail-closed semantics."""

from __future__ import annotations

import pytest

from agentwall.policy.engine import EvalContext, PolicyEngine
from agentwall.policy.loader import deep_merge, load_policy
from agentwall.policy.models import Action, ActionType, Decision, GuardResult
from agentwall.policy.schema import ConfigError, PolicyConfig, build


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTWALL_CONFIG_DIR", str(tmp_path / "cfg"))
    (tmp_path / "ws").mkdir()
    return tmp_path / "ws"


def test_presets_load(ws):
    for name in ("audit", "balanced", "strict"):
        pol = load_policy(ws, preset=name)
        assert pol.preset == name
    assert load_policy(ws, "audit").config.enforce is False
    assert load_policy(ws, "audit").config.fail_mode == "open"
    s = load_policy(ws, "strict").config
    assert s.network.unlisted_action == "block" and s.network.allow_domains == []
    assert s.shell.mutation_action == "prompt" and s.sandbox.required
    b = load_policy(ws, "balanced").config
    assert "pypi.org" in b.network.allow_domains and b.network.unlisted_action == "prompt"


def test_default_preset_is_balanced(ws):
    assert load_policy(ws).preset == "balanced"


def test_merge_order_and_append(ws, tmp_path):
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "config.yaml").write_text("preset: strict\nnetwork:\n  allow_domains: [a.example]\n")
    (ws / ".agentwall.yaml").write_text("network:\n  allow_domains+: [b.example]\n  allow_local: ['localhost:3000']\n")
    pol = load_policy(ws)
    assert pol.preset == "strict"  # global picks preset
    assert pol.config.network.allow_domains == ["a.example", "b.example"]  # repo appends to global
    assert pol.config.network.allow_local == ["localhost:3000"]
    assert pol.sources[0] == "<preset:strict>" and len(pol.sources) == 3


def test_append_to_defaults(ws):
    (ws / ".agentwall.yaml").write_text("filesystem:\n  read_deny+: ['~/secret-stuff']\n")
    cfg = load_policy(ws).config
    assert "~/.ssh" in cfg.filesystem.read_deny and "~/secret-stuff" in cfg.filesystem.read_deny


def test_cli_preset_overrides_repo_enforcement(ws):
    (ws / ".agentwall.yaml").write_text("preset: strict\nenforce: true\n")
    cfg = load_policy(ws, preset="audit").config
    assert cfg.preset == "audit" and cfg.enforce is False


@pytest.mark.parametrize("text,needle", [
    ("netwrk: {}\n", ".agentwall.yaml:netwrk: unknown key (did you mean 'network'?)"),
    ("network:\n  unlisted_action: maybe\n", "network.unlisted_action: must be one of 'allow', 'prompt', 'block'"),
    ("network:\n  allow_domains: pypi.org\n", "network.allow_domains: expected a list"),
    ("enforce: yes-please\n", "enforce: expected true/false"),
    ("approvals:\n  timeout_s: 1.5\n", "approvals.timeout_s: expected an integer"),
    ("[1, 2]\n", "top level must be a mapping"),
    ("a: [\n", "invalid YAML: line"),
    ("preset: paranoid\n", "preset: must be one of 'audit', 'balanced', 'strict' (got 'paranoid')"),
])
def test_invalid_config_messages(ws, text, needle):
    (ws / ".agentwall.yaml").write_text(text)
    with pytest.raises(ConfigError) as exc:
        load_policy(ws)
    assert needle in str(exc.value)


def test_deep_merge_replaces_lists_and_merges_dicts():
    assert deep_merge({"a": {"x": 1, "l": [1]}}, {"a": {"y": 2, "l": [2]}}) == {"a": {"x": 1, "y": 2, "l": [2]}}
    assert deep_merge({"l": [1]}, {"l+": [2]}) == {"l": [1, 2]}


def test_build_rejects_unknown_nested():
    with pytest.raises(ConfigError, match="config.secrets.bogus: unknown key"):
        build(PolicyConfig, {"secrets": {"bogus": 1}}, "config")


# ------------------------------------------------------------------ engine


class Boom:
    name = "boom"
    handles = frozenset(ActionType)

    def check(self, action, ctx):
        raise RuntimeError("kaboom")


class Blocker:
    name = "blocker"
    handles = frozenset({ActionType.SHELL})

    def check(self, action, ctx):
        return GuardResult.block("test.block", "nope")


def _engine(preset, guards, ws):
    cfg = load_policy(ws, preset).config
    return PolicyEngine(EvalContext(config=cfg, workspace=ws), guards=guards)


def test_fail_closed_in_enforcing_presets(ws):
    for preset in ("balanced", "strict"):
        v = _engine(preset, [Boom()], ws).evaluate(Action("agent", ActionType.SHELL, "ls"))
        assert v.decision == Decision.PROMPT_HUMAN and v.rule_id == "internal.error"
        assert "kaboom" in v.reason


def test_fail_open_in_audit(ws):
    v = _engine("audit", [Boom()], ws).evaluate(Action("agent", ActionType.SHELL, "ls"))
    assert v.decision == Decision.AUTO_ALLOW and v.rule_id == "internal.error"


def test_audit_mode_records_would_be(ws):
    v = _engine("audit", [Blocker()], ws).evaluate(Action("agent", ActionType.SHELL, "rm -rf /"))
    assert v.decision == Decision.AUTO_ALLOW and v.would_be == Decision.AUTO_BLOCK and v.rule_id == "test.block"


def test_most_severe_wins_and_handles_filter(ws):
    e = _engine("balanced", [Blocker()], ws)
    assert e.evaluate(Action("agent", ActionType.SHELL, "x")).decision == Decision.AUTO_BLOCK
    v = e.evaluate(Action("agent", ActionType.FILE_READ, "x"))
    assert v.decision == Decision.AUTO_ALLOW and v.rule_id == "default.allow"


def test_shell_patterns_and_mcp_call_policy(ws):
    (ws / ".agentwall.yaml").write_text(
        "shell:\n  deny_patterns: ['rm\\s+-rf\\s+/']\n  prompt_patterns: ['git\\s+push']\n"
    )
    e = PolicyEngine(EvalContext(config=load_policy(ws).config, workspace=ws), guards=None)
    assert e.evaluate(Action("agent", ActionType.SHELL, "rm -rf /")).decision == Decision.AUTO_BLOCK
    assert e.evaluate(Action("agent", ActionType.SHELL, "git push origin")).decision == Decision.PROMPT_HUMAN
    strict = PolicyEngine(EvalContext(config=load_policy(ws, "strict").config, workspace=ws))
    v = strict.evaluate(Action("mcp:gh", ActionType.MCP_CALL, "create_issue"))
    assert v.decision == Decision.PROMPT_HUMAN and v.rule_id == "mcp.call_policy"
