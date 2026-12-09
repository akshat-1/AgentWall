"""Policy packs (extends), locked keys, the CI linter and approval snippets."""

from __future__ import annotations

import os

import pytest

from agentwall.policy import lint, snippets
from agentwall.policy.loader import builtin_packs, load_policy
from agentwall.policy.schema import ConfigError


def _ws(tmp_path, text, name=".agentwall.yaml"):
    (tmp_path / name).write_text(text)
    return tmp_path


def test_builtin_packs_all_load(tmp_path):
    assert {"hardened", "offline", "ci", "python", "node"} <= set(builtin_packs())
    for n in builtin_packs():
        _ws(tmp_path, f"extends: {n}\n")
        lp = load_policy(tmp_path, use_global=False)
        assert lp.sources[1] == f"<pack:{n}>"


def test_extends_order_and_appends(tmp_path):
    (tmp_path / "team").mkdir()
    (tmp_path / "team" / "base.yaml").write_text("extends: [hardened]\nnetwork:\n  allow_domains+: [a.team.test]\n"
                                                 "breakers:\n  repeat_failures: 4\n")
    _ws(tmp_path, "extends: [./team/base.yaml, python]\nnetwork:\n  allow_domains+: [b.repo.test]\n")
    lp = load_policy(tmp_path, use_global=False)
    c = lp.config
    assert [os.path.basename(s) for s in lp.sources] == ["<preset:balanced>", "<pack:hardened>", "base.yaml",
                                                         "<pack:python>", ".agentwall.yaml"]
    assert {"a.team.test", "b.repo.test", "pypi.org", "github.com"} <= set(c.network.allow_domains)
    assert c.breakers.repeat_failures == 4  # team overrides hardened's 3
    assert c.filesystem.protected_write_action == "block" and c.sandbox.required


def test_offline_pack_replaces_list(tmp_path):
    _ws(tmp_path, "extends: offline\nnetwork:\n  allow_domains+: [only.test]\n")
    c = load_policy(tmp_path, use_global=False).config
    assert c.network.allow_domains == ["only.test"] and c.network.unlisted_action == "block"


@pytest.mark.parametrize("text,match", [
    ("extends: [nosuchpack]\n", "unknown pack"),
    ("extends: [./missing.yaml]\n", "not found"),
    ("extends: 3\n", "expected a pack"),
    ("extends: [./a.yaml]\n", "cycle"),
    ("extends: [./bad.yaml]\n", "bad.yaml:network.nope: unknown key"),
    ("locked: [network.nope]\n", "unknown setting"),
])
def test_extends_errors(tmp_path, text, match):
    (tmp_path / "a.yaml").write_text("extends: [./.agentwall.yaml]\n")
    (tmp_path / "bad.yaml").write_text("network:\n  nope: 1\n")
    _ws(tmp_path, text)
    with pytest.raises(ConfigError, match=match):
        load_policy(tmp_path, use_global=False)


def test_global_locked_keys_beat_repo(tmp_path):
    g = tmp_path / "global.yaml"
    g.write_text("preset: strict\nlocked: [preset, network.allow_domains, approvals.non_interactive]\n"
                 "network:\n  allow_domains: [corp.test]\n")
    ws = tmp_path / "ws"
    ws.mkdir()
    _ws(ws, "preset: audit\nlocked: [env]\nnetwork:\n  allow_domains+: [evil.test]\n  deny_domains: [x.test]\n"
            "approvals:\n  non_interactive: allow\n")
    lp = load_policy(ws, global_path=g)
    c = lp.config
    assert c.preset == "strict" and c.enforce
    assert c.network.allow_domains == ["corp.test"] and c.network.deny_domains == ["x.test"]
    assert c.approvals.non_interactive == "block"
    text = "\n".join(lp.overridden)
    assert "network.allow_domains is locked" in text and "preset is locked" in text and "only applies" in text
    assert load_policy(ws, global_path=g, preset="balanced").config.preset == "balanced"  # the user's own flag


def test_line_of():
    text = "network:\n  allow_domains+:\n    - a\n    - '*.com'\nfs: 1\n"
    assert lint.line_of(text, ["network", "allow_domains", 1]) == 4
    assert lint.line_of(text, ["fs"]) == 5
    assert lint.line_of(text, ["network", "missing"]) == 1


def _codes(tmp_path, text, **kw):
    _ws(tmp_path, text)
    findings, _ = lint.check(tmp_path, **kw)
    return {f.code: f for f in findings}


def test_lint_flags_risky_settings(tmp_path):
    codes = _codes(tmp_path, """preset: audit
network:
  allow_domains+: ["*", "*.io", "ok.example.com"]
  block_private: false
filesystem:
  read_allow: ["~/.ssh"]
  write_allow: ["~"]
  protected_write: [.git/hooks]
env:
  scrub: false
  allow: [GITHUB_TOKEN]
sandbox:
  backend: none
  allow_sockets: [/var/run/docker.sock]
approvals:
  non_interactive: allow
mcp:
  pinning: false
""")
    for c in ("preset-audit", "broad-domain", "private-allowed", "credential-exposed", "fs-root", "unprotected",
              "env-unscrubbed", "env-secret", "no-sandbox", "daemon-socket", "headless-allow", "pinning-off"):
        assert c in codes, c
    assert codes["broad-domain"].line == 3 and codes["no-sandbox"].file.endswith(".agentwall.yaml")


def test_lint_clean_and_secret(tmp_path):
    assert all(f.level == "info" for f in lint.check(tmp_path)[0])  # no config at all
    codes = _codes(tmp_path, "extends: [hardened]\nnetwork:\n  allow_domains+: [api.example.com]\n")
    assert not [c for c, f in codes.items() if f.level != "info"]
    codes = _codes(tmp_path, "# token: AKIAIOSFODNN7EXAMPLE\nnetwork: {}\n")
    assert codes["committed-secret"].line == 1


def test_require_and_baseline(tmp_path):
    codes = _codes(tmp_path, "network:\n  allow_domains+: [x.test]\n", require=["hardened"], baselines=["hardened"])
    assert "missing-pack" in codes and "looser-than-baseline" in codes
    codes = _codes(tmp_path, "extends: [hardened]\n", require=["hardened"], baselines=["hardened"])
    assert "missing-pack" not in codes and "looser-than-baseline" not in codes
    loose = lint.compare(lint.effective_of("hardened", tmp_path), lint.effective_of("offline", tmp_path))
    assert any("protected_write_action" in m for m in loose) and any("sandbox.required" in m for m in loose)
    assert not any("allow_domains" in m for m in loose)  # offline is stricter there


def test_snippets():
    ev = {"rule_id": "network.unlisted", "target": "https://api.foo.test:443", "action_type": "network"}
    (s,) = snippets.suggest(ev)
    assert s["yaml"] == 'network:\n  allow_domains+:\n    - "api.foo.test"\n'
    ev = {"rule_id": "fs.protected_write", "target": "x", "action_type": "shell",
          "detail": {"guard": {"path": "/w/.github/workflows/ci.yml"}}}
    (s,) = snippets.suggest(ev, "/w")
    assert ".github/workflows" not in s["yaml"] and ".git/hooks" in s["yaml"]
    ev = {"rule_id": "taint.escalate", "target": "rm x", "detail": {"guard": {"taint": {"sources": [
        {"actor": "mcp:web", "channel": "mcp"}, {"actor": "agent", "channel": "http:http://docs.test/a"}]}}}}
    titles = [s["title"] for s in snippets.suggest(ev)]
    assert titles == ["Trust MCP server web", "Trust responses from docs.test"]
    sec = snippets.suggest({"rule_id": "secrets.outbound", "target": "http://x/?k=ghp_secretvalue"})
    assert "ghp_" not in sec[0]["yaml"]
    assert snippets.suggest({"rule_id": "ssrf.metadata_ip", "target": "http://169.254.169.254/"})[0]["yaml"] == ""
    quoted = snippets.suggest({"rule_id": "network.unlisted", "target": 'http://a"b.test/'})
    assert all('"\n' in s["yaml"] or not s["yaml"] for s in quoted)
