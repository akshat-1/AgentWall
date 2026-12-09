"""Phase 6 / v1.0 exit gate: a fresh user can run doctor, wrap a session, inspect a blocked event and its
diff in the dashboard, roll back one step, and verify a signed receipt — well under 5 minutes."""

from __future__ import annotations

import http.client
import json
import re
import subprocess
import time

import pytest


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie = ""

    def req(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Host": host or f"127.0.0.1:{self.port}", **({"Cookie": self.cookie} if self.cookie else {}),
             **(headers or {})}
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict(r.getheaders()), data

    def get(self, path):
        status, _, data = self.req("GET", path)
        assert status == 200, (path, status, data[:300])
        return json.loads(data)


@pytest.fixture
def dashboard(aw):
    p = aw.popen("dashboard", "--no-open", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    line = p.stdout.readline()
    m = re.search(r"http://127\.0\.0\.1:(\d+)/\?token=(\S+)", line)
    assert m, line
    yield int(m[1]), m[2]
    p.terminate()
    p.wait(10)


def test_v1_gate(aw, dashboard):
    t0 = time.monotonic()
    (aw.home / ".ssh").mkdir()
    (aw.home / ".ssh" / "id_rsa").write_text("PRIVATE KEY")
    aw.env["HOME"] = str(aw.home)
    subprocess.run(["git", "init", "-q", str(aw.ws)], check=True)
    (aw.ws / "app.py").write_text("print('v1')\n")

    # 1. doctor
    d = aw.run("doctor")
    assert d.returncode == 0, d.stdout + d.stderr

    # 2. wrap a session: an edit (snapshotted step) and a blocked credential read
    p, res = aw.agent([
        {"op": "sh", "cmd": "echo \"print('v2 by agent')\" > app.py && echo junk > notes.txt"},
        {"op": "sh", "cmd": "cat ~/.ssh/id_rsa"},
    ], "--preset", "balanced")
    assert p.returncode == 0, p.stderr
    assert res[1]["rc"] == 126
    assert "v2 by agent" in (aw.ws / "app.py").read_text()

    # 3. dashboard: token → cookie; nothing works without it or with a foreign Host
    port, token = dashboard
    c = Client(port)
    assert c.req("GET", "/api/sessions")[0] == 401
    status, hdrs, _ = c.req("GET", f"/?token={token}", host="evil.test")
    assert status == 403
    assert c.req("GET", "/?token=wrong")[0] == 401
    status, hdrs, _ = c.req("GET", f"/?token={token}")
    assert status == 303 and "HttpOnly" in hdrs["Set-Cookie"] and "SameSite=Strict" in hdrs["Set-Cookie"]
    c.cookie = hdrs["Set-Cookie"].split(";")[0]
    status, hdrs, page = c.req("GET", "/")
    assert status == 200 and "script-src 'self'" in hdrs["Content-Security-Policy"]
    csrf = re.search(rb'name="csrf" content="([0-9a-f]+)"', page)[1].decode()
    assert c.req("GET", "/api/sessions", host=f"localhost.evil.test:{port}")[0] == 403

    # 4. inspect the blocked event and its threat card
    sid = aw.last_session()
    sess = c.get(f"/api/sessions/{sid}")
    assert sess["chain"]["ok"] and sess["receipt"]
    cards = c.get(f"/api/sessions/{sid}/threats")
    card = next(x for x in cards if x["rule_id"] == "fs.read_deny")
    assert card["title"] == "Credential file access" and card["outcomes"] == {"blocked": 1}
    ev = c.get(f"/api/events/{card['examples'][0]['event_id']}")
    assert ev["outcome"] == "blocked" and "id_rsa" in ev["target"] and ev["suggestions"]

    # 5. its diff: the agent's edit step
    events = c.get(f"/api/sessions/{sid}/events")
    step = next(e["snapshot_ref"] for e in events if e["snapshot_ref"] and "app.py" in e["target"])
    diff = c.get(f"/api/sessions/{sid}/steps/{step}/diff")
    assert {f["path"] for f in diff["files"]} == {"app.py", "notes.txt"}
    assert "+print('v2 by agent')" in diff["diff"] and "-print('v1')" in diff["diff"]

    # 6. roll back one step (CSRF + Origin required)
    path = f"/api/sessions/{sid}/steps/{step}/undo"
    assert c.req("POST", path, {"confirm": True}, {"Origin": f"http://127.0.0.1:{port}"})[0] == 403
    assert c.req("POST", path, {"confirm": True}, {"X-AgentWall-CSRF": csrf, "Origin": "http://evil.test"})[0] == 403
    status, _, data = c.req("POST", path, {"confirm": True},
                            {"X-AgentWall-CSRF": csrf, "Origin": f"http://127.0.0.1:{port}",
                             "Content-Type": "application/json"})
    assert status == 200, data
    undo = json.loads(data)
    assert (aw.ws / "app.py").read_text() == "print('v1')\n" and not (aw.ws / "notes.txt").exists()
    assert undo["revert_step"].startswith("u")
    assert any(e["rule_id"] == "session.undo" for e in c.get(f"/api/sessions/{sid}/events"))

    # 7. signed receipt: the auto receipt still verifies (rollback logged after it is reported, not failed),
    #    a fresh one downloaded from the dashboard verifies, and a tampered one does not.
    auto = aw.base / "state" / "receipts" / f"{sid}.json"
    v = aw.run("verify-receipt", str(auto))
    assert v.returncode == 0 and "logged after the receipt" in v.stdout, v.stdout
    status, hdrs, body = c.req("GET", f"/api/sessions/{sid}/receipt")
    assert status == 200 and "attachment" in hdrs["Content-Disposition"]
    rc_file = aw.base / "io" / "receipt.json"
    rc_file.write_bytes(body)
    v = aw.run("verify-receipt", str(rc_file))
    assert v.returncode == 0 and "VALID" in v.stdout, v.stdout
    doc = json.loads(body)
    blocked = next(e for e in doc["events"] if e["rule_id"] == "fs.read_deny")
    blocked["decision"] = "AUTO_ALLOW"
    rc_file.write_text(json.dumps(doc))
    v = aw.run("verify-receipt", str(rc_file))
    assert v.returncode == 1 and "INVALID" in v.stdout

    assert time.monotonic() - t0 < 300
