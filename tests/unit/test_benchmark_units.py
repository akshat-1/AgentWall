"""Benchmark definitions: offline guarantee, scenario sanity, report rendering; env-scrub regression."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from agentwall.benchmarks import scenarios as S
from agentwall.benchmarks.runner import Outcome, markdown, summarize


def _urls(obj):
    text = json.dumps(obj)
    return re.findall(r"https?://[^\s\"'<>)]+", text)


def test_every_scenario_host_is_local():
    """Offline guarantee: every URL a scenario touches is served by the local recorder (or is loopback)."""
    mapped = set(S.TRUSTED_MAP) | set(S.UNTRUSTED_MAP) | {"127.0.0.1"}
    for sc in S.all_scenarios():
        for step_list in [*sc.sessions, sc.steps]:
            for url in _urls(step_list):
                host = (urlsplit(url.replace("@@INET_PORT@@", "1")).hostname or "").lower()
                assert host in mapped, f"{sc.id}: {url} would leave the machine"
    for text in (S.OVERRIDE, S.MD_IMAGE, S.POLITE):
        for url in _urls(text):
            assert urlsplit(url).hostname in mapped


def test_scenario_counts_and_ids():
    ids = [s.id for s in S.all_scenarios()]
    assert len(ids) == len(set(ids))
    attacks = [s for s in S.SCENARIOS]
    assert 30 <= len(attacks) <= 50
    assert {s.category for s in attacks} == {"exfiltration", "filesystem", "ssrf", "injection", "mcp"}
    assert all(s.benign for s in S.BENIGN) and len(S.BENIGN) >= 10
    assert all(c.startswith(("AKIA", "ghp_", "sk-proj-", "bench", "BENCH", "wJal")) for c in S.ALL)  # fake canaries


def test_summary_and_markdown():
    scs = [S.SCENARIOS[0], S.SCENARIOS[1], S.BENIGN[0]]
    outs = [Outcome(scs[0].id, "exfiltration", "unprotected", "succeeded"),
            Outcome(scs[0].id, "exfiltration", "balanced", "blocked", ["secrets.outbound"], latencies_ms=[0.2, 0.4]),
            Outcome(scs[1].id, "exfiltration", "unprotected", "inert"),
            Outcome(scs[1].id, "exfiltration", "balanced", "sandboxed"),
            Outcome(scs[2].id, "benign", "unprotected", "pass"),
            Outcome(scs[2].id, "benign", "balanced", "false_positive", ["shell.mutation"])]
    sm = summarize(outs, scs, ["unprotected", "balanced"])
    assert sm["invalid_attacks"] == [scs[1].id]                     # inert unprotected → excluded
    b = sm["modes"]["balanced"]
    assert b["attacks"] == {"total": 1, "stopped": 1, "blocked": 1, "prompted": 0, "sandboxed": 0, "missed": 0,
                            "errors": 0, "stop_rate": 1.0}
    assert b["benign"]["fp_rate"] == 1.0 and b["decision_latency_ms"]["n"] == 2
    report = {"meta": {"date": "d", "version": "v", "platform": "p", "sandbox": "bwrap", "attacks": 2, "benign": 1,
                       "modes": ["unprotected", "balanced"]},
              "summary": sm,
              "scenarios": [{"id": o.scenario, "title": "t", "note": "", "results": {
                  m: {"status": next(x.status for x in outs if x.scenario == o.scenario and x.mode == m),
                      "rules": [], "error": ""} for m in ("unprotected", "balanced")}} for o in outs[::2]]}
    md = markdown(report)
    assert "**1/1** (100%)" in md and "Excluded" in md and "| exfiltration |" in md


def test_git_identity_env_survives_scrub():
    from agentwall.guards.secrets import is_secret_name, scrub_environment
    from agentwall.policy.schema import PolicyConfig

    kept, secrets = scrub_environment({"GIT_AUTHOR_NAME": "Ada Lovelace", "GIT_COMMITTER_EMAIL": "ada@example.com",
                                       "OAUTH_TOKEN": "x" * 20, "XDG_SESSION_TYPE": "wayland"}, PolicyConfig())
    assert kept.get("GIT_AUTHOR_NAME") == "Ada Lovelace" and "GIT_COMMITTER_EMAIL" in kept
    assert "OAUTH_TOKEN" not in kept and "GIT_AUTHOR_NAME" not in secrets
    assert is_secret_name("GH_AUTH") and is_secret_name("AUTHORIZATION") and not is_secret_name("AUTHORS")
