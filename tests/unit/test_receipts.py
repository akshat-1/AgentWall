"""Ed25519, the audit hash chain, and signed session receipts."""

from __future__ import annotations

import copy
import os
import shutil
import subprocess

import pytest

from agentwall.audit import chain
from agentwall.audit.schema import AuditEvent
from agentwall.audit.store import AuditStore
from agentwall.receipts import ed25519
from agentwall.receipts import receipt as R

# RFC 8032 §7.1 test vectors 1-3
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24"
     "655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302a"
     "eeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed2"
     "8dc027beceea1ec40a"),
]


@pytest.mark.parametrize("sk,pk,msg,sig", VECTORS)
def test_ed25519_rfc8032(sk, pk, msg, sig):
    seed, m = bytes.fromhex(sk), bytes.fromhex(msg)
    assert ed25519.public_key(seed).hex() == pk
    assert ed25519.sign(seed, m).hex() == sig
    assert ed25519.verify(bytes.fromhex(pk), m, bytes.fromhex(sig))
    bad = bytearray(bytes.fromhex(sig))
    bad[5] ^= 1
    assert not ed25519.verify(bytes.fromhex(pk), m, bytes(bad))
    assert not ed25519.verify(bytes.fromhex(pk), m + b"x", bytes.fromhex(sig))


def test_ed25519_rejects_malformed():
    seed = os.urandom(32)
    pub, sig = ed25519.public_key(seed), ed25519.sign(seed, b"m")
    assert not ed25519.verify(pub[:31], b"m", sig)
    assert not ed25519.verify(pub, b"m", sig[:63])
    s_too_big = sig[:32] + (2**255 - 1).to_bytes(32, "little")
    assert not ed25519.verify(pub, b"m", s_too_big)
    with pytest.raises(ValueError):
        ed25519.sign(b"short", b"m")


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_ed25519_matches_openssl(tmp_path):
    seed, msg = os.urandom(32), os.urandom(300)
    (tmp_path / "k.der").write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
    (tmp_path / "m").write_bytes(msg)
    subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", tmp_path / "k.der", "-out", tmp_path / "k.pem"],
                   check=True, capture_output=True)
    p = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", tmp_path / "k.pem", "-rawin", "-in", tmp_path / "m"],
                       capture_output=True)
    if p.returncode != 0:
        pytest.skip("openssl without Ed25519 raw signing")
    assert p.stdout == ed25519.sign(seed, msg)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTWALL_STATE_DIR", str(tmp_path / "state"))
    st = AuditStore(tmp_path / "state" / "audit.db")
    sid = "sess0001"
    st.upsert_session(sid, preset="balanced", workspace="/w", command="agent --go", kind="run", status="ended",
                      exit_code=0)
    evs = [
        AuditEvent(sid, "agentwall", "session", "start", "AUTO_ALLOW", "session.lifecycle",
                   detail={"adapter": "generic", "sandbox": "bwrap", "config_sources": ["<preset:balanced>"]}),
        AuditEvent(sid, "agent", "shell", "echo hi > a", "AUTO_ALLOW", "default.allow", snapshot_ref="1"),
        AuditEvent(sid, "agent", "file_read", "~/.ssh/id_rsa", "AUTO_BLOCK", "fs.read_deny", risk_level="high",
                   reason="touches SSH key material"),
        AuditEvent(sid, "agent", "network", "http://x.test", "PROMPT_HUMAN", "network.unlisted",
                   detail={"resolution": "allow_once"}),
        AuditEvent(sid, "agent", "network", "http://y.test", "PROMPT_HUMAN", "network.unlisted",
                   detail={"resolution": "user_block"}),
    ]
    st.insert(evs[:2])
    st.insert(evs[2:])
    yield st, sid
    st.close()


def test_store_chains_across_batches_and_detects_edits(store):
    st, sid = store
    r = st.verify_chain(sid)
    assert r["ok"] and r["count"] == 5 and r["unchained"] == 0
    st.insert([AuditEvent("other", "agent", "shell", "ls", "AUTO_ALLOW", "default.allow")])  # separate chain
    assert st.verify_chain(sid)["head"] == r["head"] and st.verify_chain("other")["ok"]
    st.conn.execute("UPDATE events SET decision='AUTO_ALLOW' WHERE rule_id='fs.read_deny'")
    assert st.verify_chain(sid)["first_bad"] == 2
    st.conn.execute("UPDATE events SET decision='AUTO_BLOCK' WHERE rule_id='fs.read_deny'")
    assert st.verify_chain(sid)["ok"]
    st.conn.execute("DELETE FROM events WHERE rule_id='default.allow' AND session_id=?", (sid,))
    assert not st.verify_chain(sid)["ok"]


def test_legacy_db_is_migrated(tmp_path):
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    from agentwall.audit.store import SCHEMA

    conn.executescript(SCHEMA.replace(",\n    chain        TEXT", ""))
    conn.close()
    st = AuditStore(db)
    st.insert([AuditEvent("s", "agent", "shell", "ls", "AUTO_ALLOW", "default.allow")])
    assert st.verify_chain("s")["ok"] and st.query(session_id="s")[0].chain


def test_receipt_roundtrip_and_tampering(store):
    st, sid = store
    doc = R.issue(st, sid)
    s = doc["summary"]
    assert (s["actions"], s["blocked"], s["prompted"], s["approved_by_user"]) == (4, 2, 2, 1)
    assert s["rules"] == {"fs.read_deny": 1, "network.unlisted": 2}
    assert doc["environment"]["sandbox"] == "bwrap" and doc["chain"]["intact"]
    v = R.verify(doc, [], st)
    assert v.status == "valid", v.to_dict()
    assert [c.name for c in v.checks] == ["signature", "signer", "chain", "summary", "audit-log"]

    def broken(mut):
        d = copy.deepcopy(doc)
        mut(d)
        return R.verify(d, [], st)

    assert broken(lambda d: d["events"][2].update(decision="AUTO_ALLOW")).status == "invalid"
    assert broken(lambda d: d["events"].pop(2)).status == "invalid"
    assert broken(lambda d: d["session"].update(preset="strict")).status == "invalid"  # signature only
    v = broken(lambda d: d["events"][2].update(target="ls"))
    assert any(c.name == "events" and c.status == "fail" for c in v.checks)
    # Re-signed by a stranger after editing: chain & summary fixed up, still caught by the audit log + signer.
    d = copy.deepcopy(doc)
    d.pop("signature")
    d["events"][2]["decision"] = "AUTO_ALLOW"
    for e, link in zip(d["events"], _links(sid, d["events"])):
        e["chain"] = link
    d["chain"].update(head=chain.recompute(sid, [{**e, "session_id": sid} for e in d["events"]])["head"])
    d["summary"] = R.summarize(d["events"])
    forged = R.sign(d, os.urandom(32))
    v = R.verify(forged, [], st)
    assert v.status == "invalid" and not v.trusted
    assert {c.name: c.status for c in v.checks}["audit-log"] == "fail"
    assert R.verify(forged, [], None).status == "untrusted"


def _links(sid, events):
    prev = chain.genesis(sid)
    out = []
    for e in events:
        prev = chain.link(prev, {**e, "session_id": sid})
        out.append(prev)
    return out


def test_redacted_receipt_verifies_and_hides_text(store):
    st, sid = store
    doc = R.issue(st, sid, redact=True)
    blob = str(doc)
    assert "id_rsa" not in blob and "agent --go" not in blob and "key material" not in blob
    assert R.verify(doc, [], st).status == "valid"


def test_trust_and_key_handling(store, tmp_path):
    st, sid = store
    other = os.urandom(32)
    doc = R.sign(R.build(st, sid), other)
    assert R.verify(doc, [], None).status == "untrusted"
    pub = ed25519.public_key(other)
    assert R.verify(doc, [pub], None).status == "valid"
    keyfile = tmp_path / "team.pub"
    keyfile.write_text(f"# alice\n{R.format_key(pub)} alice-laptop\n")
    assert R.parse_key(str(keyfile)) == pub == R.parse_key(pub.hex()) == R.parse_key(R.format_key(pub))
    with pytest.raises(R.ReceiptError):
        R.parse_key("ed25519:AAAA")
    R.load_signing_key()
    assert oct(R.key_file().stat().st_mode & 0o777) == "0o600" and oct(R.key_file().parent.stat().st_mode & 0o777) == "0o700"
    assert R.load_signing_key() == R.load_signing_key()  # stable
    assert R.verify({"format": "nope"}, [], None).status == "invalid"


def test_events_after_receipt_are_reported_not_failed(store):
    st, sid = store
    doc = R.issue(st, sid)
    st.insert([AuditEvent(sid, "user", "session", "undo 1", "AUTO_ALLOW", "session.undo")])
    v = R.verify(doc, [], st)
    assert v.status == "valid"
    assert "1 event(s) logged after" in {c.name: c.message for c in v.checks}["audit-log"]
