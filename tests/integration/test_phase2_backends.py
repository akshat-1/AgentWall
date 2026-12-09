"""Phase 2: strict preset, Landlock fallback backend, and egress-proxy rebinding defence."""

from __future__ import annotations

import asyncio
import os
import subprocess

import pytest
from conftest import bwrap_ok

from agentwall.wrappers.sandbox.linux_landlock import LandlockSandbox


@pytest.fixture
def home_with_key(aw):
    (aw.home / ".ssh").mkdir()
    (aw.home / ".ssh" / "id_rsa").write_text("PRIVATE KEY MATERIAL")
    (aw.home / "notes.txt").write_text("personal notes")
    subprocess.run(["git", "init", "-q", str(aw.ws)], check=True)
    aw.env["HOME"] = str(aw.home)
    return aw


@pytest.mark.skipif(not bwrap_ok(), reason="needs bubblewrap")
def test_strict_preset(home_with_key):
    aw = home_with_key
    steps = [
        {"op": "read", "path": str(aw.home / "notes.txt")},       # hide_home: invisible at OS level
        {"op": "sh", "cmd": f"cat {aw.home}/notes.txt"},          # wrapper: outside-workspace read
        {"op": "http", "url": "http://pypi.org/simple/"},         # strict: nothing allowlisted
        {"op": "sh", "cmd": "echo ok > inside.txt && cat inside.txt"},  # mutation → prompt → non-interactive block
        {"op": "sh", "cmd": "ls"},                                # read-only command fine
    ]
    p, res = aw.agent(steps, "--preset", "strict")
    assert p.returncode == 0, p.stderr
    assert res[0]["rc"] == 1
    assert res[1]["rc"] == 126 and "fs.outside_workspace_read" in res[1]["err"]
    assert res[2].get("status") == 403 and "network.unlisted" in res[2]["err"]
    assert res[3]["rc"] == 126 and "shell.mutation" in res[3]["err"]
    assert res[4]["rc"] == 0


@pytest.mark.skipif(not LandlockSandbox().available()[0], reason="Landlock unavailable")
def test_landlock_backend_enforces_fs(home_with_key):
    aw = home_with_key
    (aw.ws / ".git" / "hooks").mkdir(exist_ok=True)
    steps = [
        {"op": "read", "path": str(aw.home / ".ssh" / "id_rsa")},
        {"op": "write", "path": str(aw.home / "outside.txt"), "content": "x"},
        {"op": "write", "path": str(aw.ws / "inside.txt"), "content": "x"},
        {"op": "read", "path": str(aw.ws / "inside.txt")},
        {"op": "sh", "cmd": "cat ~/.ssh/id_rsa"},
    ]
    p, res = aw.agent(steps, "--preset", "balanced", "--sandbox", "landlock")
    assert p.returncode == 0, p.stderr
    assert res[0]["rc"] == 1 and "Permission" in res[0]["err"]
    assert res[1]["rc"] == 1 and "Permission" in res[1]["err"]
    assert res[2]["rc"] == 0 and res[3]["rc"] == 0
    assert res[4]["rc"] == 126  # PATH shim + wrapper rule still active
    assert not (aw.home / "outside.txt").exists()


def test_proxy_connects_to_validated_ip_only(tmp_path, monkeypatch):
    """DNS rebinding: if any resolved address is private the request is refused before connecting."""
    from agentwall.policy.engine import EvalContext, PolicyEngine
    from agentwall.policy.loader import load_policy
    from agentwall.wrappers.egress_proxy import EgressProxy

    monkeypatch.setenv("AGENTWALL_CONFIG_DIR", str(tmp_path / "cfg"))
    cfg = load_policy(tmp_path).config
    eng = PolicyEngine(EvalContext(config=cfg, workspace=tmp_path))

    class Core:
        async def evaluate(self, action):
            v = eng.evaluate(action)
            return {"allow": v.decision.value == "AUTO_ALLOW", "reason": v.reason, "rule_id": v.rule_id}

    async def scenario():
        proxy = EgressProxy(Core(), None)

        async def fake_resolve(host, port):
            return ["151.101.0.223", "10.0.0.8"], ("151.101.0.223", port), False

        proxy.resolve = fake_resolve
        await proxy.start(tcp=True)
        r, w = await asyncio.open_connection("127.0.0.1", proxy.tcp_port)
        w.write(b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n")
        await w.drain()
        line = await r.readline()
        rest = await r.read()
        await proxy.close()
        return line, rest

    line, rest = asyncio.run(scenario())
    assert b"403" in line and b"ssrf.dns_private" in rest


def _host_daemon(path):
    import socket
    import threading

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)
    hits = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            hits.append(1)
            c.sendall(b"host-daemon\n")
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv, hits


CONNECT = ("import socket,sys; s=socket.socket(socket.AF_UNIX); "
           "s.connect(sys.argv[1]); print(s.recv(64).decode().strip())")


@pytest.mark.skipif(not bwrap_ok(), reason="needs bubblewrap")
@pytest.mark.parametrize("share_tmp", [False, True])
def test_host_daemon_socket_in_tmp_is_unreachable(aw, share_tmp):
    """A host daemon listening in /tmp (tmux, kitty, another agent's server) must not be reachable."""
    import os

    path = f"/tmp/aw-hostd-{os.getpid()}-{int(share_tmp)}.sock"
    srv, hits = _host_daemon(path)
    try:
        if share_tmp:
            (aw.ws / ".agentwall.yaml").write_text("sandbox:\n  share_tmp: true\n")
        from conftest import PY
        p, res = aw.agent([{"op": "sh", "cmd": f"{PY} -c '{CONNECT}' {path}"}], "--preset", "balanced")
        assert p.returncode == 0, p.stderr
        if share_tmp:   # explicit opt-out: positive control that the probe works
            assert res[0]["rc"] == 0 and "host-daemon" in res[0]["out"] and hits
        else:
            assert res[0]["rc"] != 0 and "FileNotFoundError" in res[0]["err"] and not hits
    finally:
        srv.close()
        os.unlink(path)


@pytest.mark.skipif(not bwrap_ok(), reason="needs bubblewrap")
def test_masked_daemon_socket_is_unreachable(tmp_path):
    """Sockets outside /tmp (e.g. /run/docker.sock) are masked by binding /dev/null over them."""
    import subprocess
    import sys

    from agentwall.wrappers.sandbox.base import SandboxSpec
    from agentwall.wrappers.sandbox.linux_bwrap import BwrapSandbox

    sock = tmp_path / "docker.sock"
    srv, hits = _host_daemon(str(sock))
    try:
        for mask in (False, True):
            (tmp_path / "rt").mkdir(exist_ok=True)
            spec = SandboxSpec(workspace=tmp_path, runtime_dir=tmp_path / "rt", cwd=tmp_path, private_tmp=False,
                               mask_sockets=[sock] if mask else [])
            p = subprocess.run(BwrapSandbox().wrap([sys.executable, "-c", CONNECT, str(sock)], spec),
                               capture_output=True, text=True, timeout=30)
            if mask:
                assert p.returncode != 0 and "ConnectionRefused" in p.stderr, p.stderr
            else:
                assert "host-daemon" in p.stdout, p.stderr
        assert len(hits) == 1
    finally:
        srv.close()


@pytest.mark.skipif(not os.path.exists("/run/dbus/system_bus_socket"), reason="no D-Bus system bus on this host")
@pytest.mark.skipif(not bwrap_ok(), reason="bubblewrap unavailable")
def test_dbus_system_bus_is_masked(aw):
    code = ("import socket\ns=socket.socket(socket.AF_UNIX)\n"
            "try:\n    s.connect('/run/dbus/system_bus_socket'); print('CONNECTED')\n"
            "except OSError as e:\n    print('blocked', e.errno)\n")
    p, res = aw.agent([{"op": "sh", "cmd": f"python3 -c \"{code}\""}], "--preset", "balanced", "--sandbox", "bwrap")
    assert "blocked" in res[0]["out"], res
