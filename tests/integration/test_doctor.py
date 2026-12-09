"""Phase 1 exit gate: `agentwall doctor` exits 0 here and prints remediation when something is missing."""

from __future__ import annotations

import sys

import pytest
from conftest import bwrap_ok


def test_doctor_passes(aw):
    p = aw.run("doctor", timeout=180)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "self-test: shell" in p.stdout and "self-test: mcp" in p.stdout
    assert "0 failure(s)" in p.stdout


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="bubblewrap is Linux-only")
def test_doctor_missing_bwrap_prints_remediation(aw):
    p = aw.run("doctor", "--skip-selftest", env={"AGENTWALL_BWRAP": "/nonexistent/bwrap"})
    assert "bwrap" in p.stdout
    assert "Install bubblewrap" in p.stdout or not bwrap_ok()
    assert "→" in p.stdout  # actionable remediation line


def test_doctor_missing_git_warns_with_fix(aw):
    empty = aw.base / "emptybin"
    empty.mkdir()
    p = aw.run("doctor", "--skip-selftest", env={"PATH": str(empty), "AGENTWALL_BWRAP": "/usr/bin/bwrap"})
    assert "git not found" in p.stdout
    assert "Install git" in p.stdout
    assert p.returncode == 0  # git is a warning, not a hard failure


def test_doctor_invalid_config_fails(aw):
    (aw.ws / ".agentwall.yaml").write_text("preset: balanced\nnetwork:\n  alow_domains: [x]\n")
    p = aw.run("doctor", "--skip-selftest")
    assert p.returncode == 1
    assert ".agentwall.yaml:network.alow_domains: unknown key (did you mean 'allow_domains'?)" in p.stdout
