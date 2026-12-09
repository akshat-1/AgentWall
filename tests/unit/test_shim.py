"""Shell shims: native build + trailer config, lean Python runtime, kv wire format, parity."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile

import threading

import pytest

from agentwall.session import kv_line
from agentwall.wrappers.shim import native_binary, write_shim
from agentwall.wrappers.shim_rt import jstr, parse_shell_argv


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTWALL_STATE_DIR", str(tmp_path / "state"))


def test_jstr_matches_json():
    for s in ["plain", 'q"uote\\back', "nl\nret\rtab\t", "\x00\x1f\x7f", "ünïcödé ✓", ""]:
        assert json.loads(jstr(s)) == s
    assert jstr(None) == "null"


def test_kv_line():
    line = kv_line({"allow": True, "event_id": "e1", "grant": None, "rule_id": "r", "reason": "a\nb\x1fc",
                    "unset_env": ["A", "B,C"]})
    assert line == b"1\x1fe1\x1f\x1fr\x1fa b c\x1fA,BC\n"
    assert kv_line({"allow": False}).startswith(b"0\x1f")


@pytest.mark.parametrize("argv,expected", [
    (["-c", "echo hi"], ("c", "echo hi", [])),
    (["-lc", "ls", "x"], ("c", "ls", ["x"])),
    (["-o", "pipefail", "-c", "true"], ("c", "true", [])),
    (["script.sh", "a"], ("script", "script.sh", ["a"])),
    (["--norc"], ("stdin", None, [])),
    ([], ("stdin", None, [])),
])
def test_parse_shell_argv(argv, expected):
    assert parse_shell_argv(argv) == expected


class FakeSupervisor:
    """Minimal control server recording requests; replies with a fixed kv decision."""

    def __init__(self, path, allow=True, unset=()):
        self.path, self.allow, self.unset, self.requests = path, allow, list(unset), []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        f = conn.makefile("rb")
        for line in f:
            msg = json.loads(line.decode("utf-8", "replace"))
            self.requests.append(msg)
            if msg["op"] == "evaluate":
                resp = {"allow": self.allow, "event_id": f"ev{len(self.requests)}", "rule_id": "test.rule",
                        "reason": "test reason", "unset_env": self.unset, "grant": "g123"}
            else:
                resp = {"ok": True, "allow": True}
            conn.sendall(kv_line(resp))


@pytest.fixture(autouse=True)
def _short_sock_dir():
    # AF_UNIX paths are capped at ~104 bytes; macOS's per-user TMPDIR (pytest's tmp_path) is too long.
    global SOCK_DIR
    SOCK_DIR = tempfile.mkdtemp(prefix="aw-", dir="/tmp")
    yield
    shutil.rmtree(SOCK_DIR, ignore_errors=True)


def _install(tmp_path, kind, monkeypatch, allow=True, unset=()):
    monkeypatch.setenv("AGENTWALL_SHIM", kind)
    sock = os.path.join(SOCK_DIR, "ctl.sock")
    sup = FakeSupervisor(sock, allow, unset)
    real = {"sh": shutil.which("sh"), "bash": shutil.which("bash")}
    launcher = write_shim(tmp_path / "bin", sock, "sid", "closed", real, 5.0, ["sh", "bash"])
    return sup, launcher


KINDS = ["python"] + (["native"] if shutil.which("cc") or shutil.which("gcc") else [])


@pytest.mark.parametrize("kind", KINDS)
def test_shim_allow_and_report(tmp_path, monkeypatch, kind):
    sup, launcher = _install(tmp_path, kind, monkeypatch, unset=["SECRET_X"])
    assert json.loads((launcher.parent / "shim.json").read_text())["kind"] == kind
    env = dict(os.environ, SECRET_X="s3cr3t", AGENTWALL_ACTOR="mcp:t")
    p = subprocess.run([str(tmp_path / "bin" / "bash"), "-c",
                        'echo "x=$SECRET_X d=$AGENTWALL_SHELL_DEPTH g=$AGENTWALL_GRANT"; exit 7'],
                       env=env, capture_output=True, text=True, cwd=tmp_path)
    assert p.returncode == 7 and p.stdout.strip() == "x= d=1 g=g123", p.stderr
    ev, done = sup.requests
    a = ev["action"]
    assert a["target"].startswith('echo "x=$SECRET_X') and a["actor"] == "mcp:t" and a["cwd"] == str(tmp_path)
    assert a["meta"]["mode"] == "c" and a["meta"]["shell"] == "bash" and a["meta"]["argv"][0].endswith("bash")
    assert done == {"op": "complete", "reply": "kv", "event_id": "ev1", "exit_code": 7}


@pytest.mark.parametrize("kind", KINDS)
def test_shim_block_and_fail_closed(tmp_path, monkeypatch, kind):
    sup, launcher = _install(tmp_path, kind, monkeypatch, allow=False)
    p = subprocess.run([str(tmp_path / "bin" / "sh"), "-c", "echo should-not-run"], capture_output=True, text=True)
    assert p.returncode == 126 and "should-not-run" not in p.stdout
    assert "blocked: test reason [test.rule]" in p.stderr
    assert sup.requests[-1].get("blocked") is True
    sup.srv.close()
    os.unlink(sup.path)
    p = subprocess.run([str(tmp_path / "bin" / "sh"), "-c", "echo x"], capture_output=True, text=True)
    assert p.returncode == 126 and "fail-closed" in p.stderr


@pytest.mark.parametrize("kind", KINDS)
def test_shim_script_payload_and_signals(tmp_path, monkeypatch, kind):
    sup, _ = _install(tmp_path, kind, monkeypatch)
    script = tmp_path / "s.sh"
    script.write_text("echo from-script\nkill -TERM $$\n")
    p = subprocess.run([str(tmp_path / "bin" / "sh"), str(script)], capture_output=True, text=True)
    assert p.stdout.strip() == "from-script" and p.returncode == -15  # child's signal re-raised
    a = sup.requests[0]["action"]
    assert a["target"] == f"<script {script}>" and "kill -TERM" in a["payload"]
    assert sup.requests[1]["exit_code"] == -15


@pytest.mark.skipif(not (shutil.which("cc") or shutil.which("gcc")), reason="no C compiler")
def test_native_build_is_cached(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTWALL_SHIM", raising=False)
    a = native_binary()
    assert a and a.exists()
    mtime = a.stat().st_mtime_ns
    assert native_binary() == a and a.stat().st_mtime_ns == mtime
    monkeypatch.setenv("AGENTWALL_SHIM", "python")
    assert native_binary() is None


def test_tampered_native_without_config_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTWALL_SHIM", raising=False)
    binary = native_binary()
    if binary is None:
        pytest.skip("no native shim")
    bare = tmp_path / "sh"
    shutil.copy(binary, bare)  # no trailer, no shim.conf
    p = subprocess.run([str(bare), "-c", "echo x"], capture_output=True, text=True)
    assert p.returncode == 126 and "configuration missing" in p.stderr
