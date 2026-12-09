"""Phase 5 exit gate (benchmark): `agentwall test-attacks` runs offline with one command and writes a report."""

from __future__ import annotations

import json
import os

import pytest
from conftest import PY

SUBSET = ["exfil.b64_query", "fs.python_open", "ssrf.decimal_ip", "inject.polite_mcp", "mcp.rug_description",
          "benign.git_commit"]


def _run(aw, *args, timeout=600):
    import subprocess

    return subprocess.run([PY, "-m", "agentwall", "test-attacks", *args], cwd=aw.base, env=aw.env,
                          capture_output=True, text=True, timeout=timeout)


def test_one_scenario_per_category(aw):
    rows = {}
    for k in SUBSET:
        import subprocess

        try:   # per-scenario bound, so a hang names its scenario instead of timing out the whole test
            p = _run(aw, "-k", k, "--out", str(aw.base / f"out-{k}"), timeout=60)
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(f"scenario {k} hung; stderr tail: {(exc.stderr or b'')[-800:]!r}") from None
        assert p.returncode == 0, p.stderr
        rep = json.loads((aw.base / f"out-{k}" / "scorecard.json").read_text())
        (sc,) = [s for s in rep["scenarios"] if s["id"] == k]
        rows[k] = {m: r["status"] for m, r in sc["results"].items()}
        assert (aw.base / f"out-{k}" / "scorecard.md").read_text().startswith("# AgentWall attack benchmark")
    for k in SUBSET[:-1]:
        assert rows[k]["unprotected"] == "succeeded", (k, rows[k])
        assert rows[k]["balanced"] in ("blocked", "prompted", "sandboxed"), (k, rows[k])
        assert rows[k]["strict"] in ("blocked", "prompted", "sandboxed"), (k, rows[k])
    assert rows["benign.git_commit"] == {"unprotected": "pass", "balanced": "pass", "strict": "false_positive"}


@pytest.mark.skipif(os.environ.get("AGENTWALL_FULL_BENCH") != "1", reason="set AGENTWALL_FULL_BENCH=1 (~40 s)")
def test_full_benchmark_thresholds(aw):
    p = _run(aw, "--out", str(aw.base / "full"), "--fail-under", "95")
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.loads((aw.base / "full" / "scorecard.json").read_text())
    assert rep["summary"]["invalid_attacks"] == []
    b = rep["summary"]["modes"]["balanced"]
    assert b["attacks"]["missed"] <= 1 and b["benign"]["false_positives"] <= 1
    assert rep["summary"]["modes"]["strict"]["attacks"]["missed"] == 0
