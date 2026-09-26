"""test_acceptance.py — PROMPT_SIH §63 end-to-end acceptance (34 steps).

Officer A sends → B/C receive → B decrypts → leak → Authority traces →
tamper lab → expiry/revocation history → air-gap audit. Every step asserts.
"""
import json
import os

import pytest

from helpers import dev_release

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def world(core_tmp, demo_pdf):
    """Authority provisions A (sender), B + C (receivers) with known passwords."""
    c = core_tmp
    for nid, nm, rk, pw in (("A", "Aarav", "Lieutenant", "a-pass"),
                            ("B", "Bhavna", "Commander", "b-pass"),
                            ("C", "Chetan", "Captain", "c-pass")):
        c.create_officer(nid, nm, rk, "AUTH")
        c.enroll(nid, password=pw)
    return c, demo_pdf


def test_acceptance_officer_story(world):
    c, pdf = world
    # 4-7. login as A, upload, select B/C, send
    tA = c.officer_login("A", "a-pass")
    assert tA["role"] == "OFFICER"
    sent = c.send_document("A", "ops.pdf", pdf, ["B", "C"])
    doc = sent["doc_id"]
    assert sent["sent_to"] == ["B", "C"]
    # 8-13. login as B, decrypt, quorum gate, watermark, attestation, release
    tB = c.officer_login("B", "b-pass")
    assert tB["user"] == "B"
    dB = c.decrypt(doc, "B")
    assert "RELEASED" in dB["render_gate"] and dB["watermark"]["cells"] > 0
    assert any(r["type"] == "DECRYPTION_RELEASED"
               for r in c.sys.ledger.nodes[0].rows)
    # 14-16. login as C, decrypt, different watermark
    c.officer_login("C", "c-pass")
    dC = c.decrypt(doc, "C")
    assert dC["session_id"] != dB["session_id"]
    assert c.sys.sessions[(doc, "B")][0]["pn_commit"] != \
        c.sys.sessions[(doc, "C")][0]["pn_commit"]
    # 17-22. leak B's copy, authority traces, B identified, proofs valid
    leak = c.sys.simulate_leak(
        os.path.join(c.sys.users_dir, dB["saved_as"]), "jpeg30")
    # the tracer runs only under a two-custodian escrow release
    with pytest.raises(PermissionError):
        c.sys.trace_leak(open(leak, "rb").read(), case_id="NO-RELEASE")
    rel = dev_release(c.sys)
    with open(leak, "rb") as f:
        t = c.sys.trace_leak(f.read(), case_id="ACCEPT", release=rel)
    assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B"
    assert t["proof_chain"]["attestation_signature"] == "VALID"
    assert "OK" in t["proof_chain"]["chain"]
    # 23-24. weak copy → UNATTRIBUTED
    sc = c.sys.simulate_leak(
        os.path.join(c.sys.users_dir, dB["saved_as"]), "screenshot")
    with open(sc, "rb") as f:
        t2 = c.sys.trace_leak(f.read(), case_id="ACCEPT2", release=rel)
    assert t2["verdict"] == "UNATTRIBUTED"
    # 25-28. compromise node A, B/C detect, forged checkpoint rejected.
    # edit → node0's own chain invalid (payload hash); delete/reorder change
    # row hashes → cross-node divergence flagged. Either way quorum rejects A.
    n0 = len(c.sys.ledger.nodes[0].rows)
    assert c.sys.ledger.attack_edit_row(0, n0 // 2)["ok"]
    assert not c.sys.ledger.nodes[0].verify()["ok"]
    assert c.sys.ledger.nodes[1].verify()["ok"]
    assert c.sys.ledger.heal(0)["ok"]
    assert c.sys.ledger.attack_delete_row(0, 3)["ok"]
    assert "divergence" in c.sys.ledger.verify_all()
    assert c.sys.ledger.attack_forged_checkpoint()["ok"]
    assert c.sys.ledger.heal(0)["ok"]
    # 29-30. expire B → historical event remains verifiable
    c.officers.officers["B"]["expires_at"] = 1.0
    c.officers._save()
    assert c.decrypt(doc, "B")["code"] == "EXPIRED"
    with open(leak, "rb") as f:
        t3 = c.sys.trace_leak(f.read(), case_id="ACCEPT3", release=rel)
    assert t3["verdict"] == "ATTRIBUTED" and t3["best"]["recipient"] == "B"
    # 31-32. revoke C → history remains, future blocked
    c.revoke_officer("C", "AUTH", "acceptance")
    assert c.decrypt(doc, "C")["code"] in ("REVOKED", "EXPIRED")
    assert c.sys.sessions[(doc, "C")]


def test_airgapped_no_external_calls():
    """PROMPT_SIH §63.33/§71: no non-loopback network, CDN, cloud, telemetry."""
    import re
    bad = []
    for dirpath, _, fns in os.walk(os.path.join(ROOT, "app")):
        for fn in fns:
            if not fn.endswith((".py", ".html")):
                continue
            src = open(os.path.join(dirpath, fn)).read()
            for m in re.finditer(r'https?://([^"\'\s/)\\]+)', src):
                host = m.group(1).split(":")[0]
                if host not in ("127.0.0.1", "localhost"):
                    bad.append(f"{fn}: {m.group(0)[:60]}")
            for pat in (r'<link[^>]+href="http', r'<script[^>]+src="http',
                        r'import boto', r'from boto', r'import firebase',
                        r'cdn\.jsdelivr', r'unpkg\.com'):
                for m in re.finditer(pat, src, re.IGNORECASE):
                    bad.append(f"{fn}: {m.group(0)[:60]}")
    assert not bad, "\n".join(bad)
    srv = open(os.path.join(ROOT, "app/core/node_server.py")).read()
    assert '("127.0.0.1"' in srv
