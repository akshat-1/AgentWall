"""Credential broker: store, backends, placeholder routing, response masking."""

from __future__ import annotations

import json
import os
import stat

import pytest

from agentwall.secrets_broker.mediator import BrokerSession, Live, Masker, make_placeholder
from agentwall.secrets_broker.store import (BrokerError, Credential, CredentialStore, FileBackend,
                                            SecretToolBackend, validate)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTWALL_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AGENTWALL_STATE_DIR", str(tmp_path / "state"))


def test_file_backend_roundtrip_and_tamper(tmp_path):
    fb = FileBackend()
    fb.set("gh", "ghp_" + "x" * 36)
    assert fb.get("gh") == "ghp_" + "x" * 36
    raw = fb.vault_path.read_text()
    assert "xxxx" not in raw and stat.S_IMODE(os.stat(fb.key_path).st_mode) == 0o600
    data = json.loads(raw)
    data["other"] = data["gh"]  # moving a record to another name must fail (name is authenticated)
    fb.vault_path.write_text(json.dumps(data))
    with pytest.raises(BrokerError):
        fb.get("other")
    c = bytearray(__import__("base64").b64decode(data["gh"]["c"]))
    c[0] ^= 1
    data["gh"]["c"] = __import__("base64").b64encode(bytes(c)).decode()
    fb.vault_path.write_text(json.dumps(data))
    with pytest.raises(BrokerError, match="integrity"):
        fb.get("gh")


def test_nonce_makes_ciphertexts_differ():
    fb = FileBackend()
    k = os.urandom(32)
    a, b = fb.encrypt(k, "n", "same-secret-value"), fb.encrypt(k, "n", "same-secret-value")
    assert a["c"] != b["c"] and fb.decrypt(k, "n", a) == fb.decrypt(k, "n", b) == "same-secret-value"


@pytest.mark.parametrize("cred,ok", [
    (Credential("gh", ["api.github.com"], "GITHUB_TOKEN"), True),
    (Credential("gh", ["*.example.com"], "X_TOKEN"), True),
    (Credential("GH", ["api.github.com"], "T"), False),
    (Credential("gh", [], "T"), False),
    (Credential("gh", ["*.com"], "T"), False),
    (Credential("gh", ["http://x.com"], "T"), False),
    (Credential("gh", ["x.com"], "PATH"), False),
    (Credential("gh", ["x.com"], "AGENTWALL_SOCK"), False),
    (Credential("gh", ["x.com"], "T", prefix="bad prefix"), False),
])
def test_validate(cred, ok):
    if ok:
        validate(cred)
    else:
        with pytest.raises(BrokerError):
            validate(cred)


def test_store_add_list_remove():
    st = CredentialStore()
    assert st.add(Credential("gh", ["api.github.com"], "GITHUB_TOKEN"), "secret-value-1", "file") == "file"
    with pytest.raises(BrokerError, match="already used"):
        st.add(Credential("gh2", ["x.test"], "GITHUB_TOKEN"), "v" * 10, "file")
    (c, backend), = st.list()
    assert c.name == "gh" and backend == "file" and st.secret("gh") == "secret-value-1"
    assert "secret-value-1" not in st.meta_path.read_text()
    assert st.remove("gh") and st.list() == [] and not st.remove("gh")


def test_secret_tool_backend_with_fake_cli(tmp_path, monkeypatch):
    db = tmp_path / "kr.json"
    fake = tmp_path / "bin" / "secret-tool"
    fake.parent.mkdir()
    fake.write_text(f"""#!{__import__('sys').executable}
import json, sys
db = {str(db)!r}
try: data = json.load(open(db))
except Exception: data = {{}}
cmd, args = sys.argv[1], sys.argv[2:]
attrs = [a for a in args if not a.startswith("--")]
key = "/".join(attrs)
if cmd == "store": data[key] = sys.stdin.read(); json.dump(data, open(db, "w"))
elif cmd == "lookup":
    if key not in data: sys.exit(1)
    sys.stdout.write(data[key])
elif cmd == "clear": data.pop(key, None); json.dump(data, open(db, "w"))
""")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    st = CredentialStore()
    assert st.add(Credential("kr", ["x.test"], "KR_TOKEN"), "keyring-secret", "keyring") == "keyring"
    assert st.secret("kr") == "keyring-secret" and "keyring-secret" in db.read_text()
    assert SecretToolBackend().get("missing") is None
    st.remove("kr")
    assert "keyring-secret" not in db.read_text()


def _session():
    a = Credential("gh", ["api.github.com"], "GITHUB_TOKEN", prefix="ghp_")
    b = Credential("corp", ["*.corp.test"], "CORP_KEY", inject_body=True)
    return BrokerSession(live=[Live(a, "REAL-GH-SECRET-123", make_placeholder(a)),
                               Live(b, "REAL-CORP-SECRET-456", make_placeholder(b))])


def test_routing_and_neutralize():
    bs = _session()
    gh, corp = (lv.placeholder for lv in bs.live)
    assert gh.startswith("ghp_AWPH") and len(gh) == 4 + 4 + 32 and gh != make_placeholder(bs.live[0].cred)
    assert bs.intercepts("api.github.com") and bs.intercepts("x.corp.test") and not bs.intercepts("github.com")
    assert bs.misdirected("evil.test", f"Bearer {gh}") == ["gh"]
    assert bs.misdirected("api.github.com", f"Bearer {gh}") == []
    assert bs.misdirected("api.github.com", f"k={corp}") == ["corp"]
    assert bs.swap("api.github.com", f"Bearer {gh} {corp}") == f"Bearer REAL-GH-SECRET-123 {corp}"
    assert bs.swap_bytes("api.github.com", gh.encode(), body=True) == gh.encode()       # gh: headers only
    assert bs.swap_bytes("a.corp.test", corp.encode(), body=True) == b"REAL-CORP-SECRET-456"
    assert bs.neutralize(f"t={gh}") == "t=[agentwall-credential:gh]"
    assert bs.env() == {"GITHUB_TOKEN": gh, "CORP_KEY": corp}


@pytest.mark.parametrize("split", range(1, 30))
def test_masker_handles_split_secrets(split):
    bs = _session()
    data = b"x" * 5 + b"REAL-GH-SECRET-123" + b"middle" + b"REAL-CORP-SECRET-456" + b"end"
    m = Masker(bs.masks())
    out = m.feed(data[:split]) + m.feed(data[split:]) + m.flush()
    assert len(out) == len(data) and b"REAL-" not in out and out.endswith(b"end")
    assert b"[agentwall:gh]" in out


def test_session_create_none_without_creds(tmp_path):
    assert BrokerSession.create("sid", tmp_path) is None
    with pytest.raises(BrokerError, match="unknown"):
        BrokerSession.create("sid", tmp_path, ["nope"])
