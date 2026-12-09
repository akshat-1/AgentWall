"""Sandbox adapters: argument/profile builders (pure) for bwrap, Landlock and Seatbelt."""

from __future__ import annotations

from pathlib import Path

from agentwall.wrappers.sandbox.base import SandboxSpec
from agentwall.wrappers.sandbox.linux_bwrap import BwrapSandbox
from agentwall.wrappers.sandbox.linux_landlock import LandlockSandbox, read_allow_paths
from agentwall.wrappers.sandbox.macos_seatbelt import build_profile


def spec(tmp_path, **kw) -> SandboxSpec:
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    rt = tmp_path / "rt"
    for d in (home / ".ssh", ws / ".git" / "hooks", rt):
        d.mkdir(parents=True, exist_ok=True)
    (home / ".netrc").write_text("x")
    base = dict(workspace=ws, runtime_dir=rt, cwd=ws, home=home,
                deny_read=[home / ".ssh", home / ".netrc", home / ".aws"],
                protected=[ws / ".git" / "hooks", ws / ".github" / "workflows"],
                shim_launcher=rt / "bin" / "agentwall-shim",
                shell_overlays={"/usr/bin/bash": str(rt / "real" / "bash")})
    base.update(kw)
    return SandboxSpec(**base)


def _pairs(args, flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag]


def test_bwrap_enforce_args(tmp_path):
    s = spec(tmp_path, network="proxy")
    a = BwrapSandbox().wrap(["agent", "--x"], s)
    assert a[a.index("--ro-bind") + 1:a.index("--ro-bind") + 3] == ["/", "/"]
    assert str(s.workspace) in _pairs(a, "--bind")
    assert str(s.home / ".ssh") in _pairs(a, "--tmpfs")                       # dir hidden
    i = [j for j, x in enumerate(a) if x == "/dev/null"][0]
    assert a[i + 1] == str(s.home / ".netrc")                                # file hidden
    assert str(s.home / ".aws") not in a                                     # nonexistent: skipped
    assert str(s.workspace / ".git" / "hooks") in _pairs(a, "--ro-bind")     # protected
    # ordering: deny/protected after the workspace bind, runtime dir ro after /tmp
    assert a.index(str(s.home / ".ssh")) > a.index(str(s.workspace))
    assert max(i for i, x in enumerate(a) if x == str(s.runtime_dir)) > a.index("/tmp")
    assert "--unshare-net" in a and "--unshare-pid" in a and "--die-with-parent" in a
    assert a[-3:] == ["--", "agent", "--x"]
    # shell overlay: real copy bound first, then shim over the real path
    assert ["--ro-bind", "/usr/bin/bash", str(s.runtime_dir / "real" / "bash")] == a[a.index("/usr/bin/bash") - 1:a.index("/usr/bin/bash") + 2]


def test_bwrap_audit_mode_observes_only(tmp_path):
    a = BwrapSandbox().wrap(["agent"], spec(tmp_path, enforce=False))
    assert a[a.index("--bind") + 1:a.index("--bind") + 3] == ["/", "/"]
    assert "--tmpfs" not in a and "--unshare-net" not in a
    assert str(tmp_path / "rt" / "bin" / "agentwall-shim") in a  # still observes shells


def test_bwrap_hide_home(tmp_path):
    s = spec(tmp_path, hide_home=True, ro_paths=[tmp_path / "home" / ".local"])
    (tmp_path / "home" / ".local").mkdir()
    a = BwrapSandbox().wrap(["agent"], s)
    assert str(s.home) in _pairs(a, "--tmpfs")
    assert str(tmp_path / "home" / ".local") in _pairs(a, "--ro-bind")


def test_landlock_read_allow_excludes_denied(tmp_path):
    root = tmp_path / "root"
    for p in ("a/x", "a/secret/inner", "b", "c"):
        (root / p).mkdir(parents=True)
    allowed = {str(p) for p in read_allow_paths([root / "a" / "secret"], root=root)}
    assert allowed == {str(root / "a" / "x"), str(root / "b"), str(root / "c")}


def test_landlock_plan(tmp_path):
    s = spec(tmp_path, network="proxy", bridge_port=4444)
    plan = LandlockSandbox().plan(s)
    paths = [p for p, _ in plan["rules"]]
    assert str(s.workspace) in paths
    assert not any(p == str(s.home / ".ssh") or p.startswith(str(s.home / ".ssh") + "/") for p in paths)
    if plan["abi"] >= 4:
        assert plan["ports"] == [4444]


def test_seatbelt_profile(tmp_path):
    s = spec(tmp_path, network="proxy", bridge_port=4444, local_ports=[3000])
    prof = build_profile(s)
    assert prof.startswith("(version 1)\n(allow default)")
    assert f'(deny file-read* (subpath "{Path(s.home / ".ssh").resolve()}"))' in prof
    assert "(deny file-write* (require-not (require-any" in prof
    assert '(allow network-outbound (remote ip "localhost:4444"))' in prof
    assert '(allow network-outbound (remote ip "localhost:3000"))' in prof
    assert f'(deny file-write* (subpath "{Path(s.workspace / ".git" / "hooks").resolve()}"))' in prof
