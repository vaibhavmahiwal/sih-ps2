"""Regression tests for the pre-judging review: each test fails on the code
as it was and passes on the fix."""
import base64
import os
import re
import secrets

import pytest

from helpers import dev_release

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = open(os.path.join(ROOT, "app", "server.py"), encoding="utf-8").read()


def _single_share_attack(share: bytes, x: int = 1):
    """What one stolen share gave away when a single coefficient was reused
    for every nibble: y = v + c*x with v in 1..17, so try every c."""
    hits = []
    for c in range(251):
        vs = [(y - c * x) % 251 for y in share]
        if all(1 <= v <= 16 for v in vs):
            nib = [v - 1 for v in vs]
            hits.append(bytes((nib[i] << 4) | nib[i + 1] for i in range(0, len(nib), 2)))
    return hits


def test_one_shamir_share_reveals_nothing():
    from app.core.crypto import shamir_combine, shamir_split
    for _ in range(20):
        secret = secrets.token_bytes(32)
        shares = shamir_split(secret)
        assert secret not in _single_share_attack(shares[0])
        # 2-of-3 still reconstructs exactly
        assert shamir_combine([(1, shares[0]), (3, shares[2])]) == secret


def test_duplicate_checkpoint_signer_counts_once(tmp_path):
    """Checkpoints are signed by the ledger nodes' own keys; one stolen node
    signature submitted twice must score 1, not 2."""
    from app.core.crypto import Authority
    from app.core.ledger import LedgerNetwork
    net = LedgerNetwork(Authority(), str(tmp_path / "ledger"))
    for i in range(3):
        net.append("publish", {"doc_id": f"D{i}"})
    good = net.checkpoint()
    assert net.verify_checkpoint(good) >= 2
    stolen = good["sigs"][0]
    assert net.verify_checkpoint(dict(good, sigs=[stolen, dict(stolen)])) == 1


def test_duplicate_escrow_approval_counts_once(tmp_path, iso, monkeypatch):
    import app.core.escrow as escrow_mod
    from app.core.crypto import Authority, dev_password
    monkeypatch.setattr(escrow_mod, "REQ_FILE", str(tmp_path / "esc.json"))

    class _Ledger:
        def append(self, *a, **k):
            return {"ack": True}
    board = escrow_mod.EscrowBoard(Authority(), _Ledger())
    r = board.request("CASE-1", "B", "DOC-1", "authority_head", "trace")
    board.approve(r["request_id"], "authority", dev_password("authority"))
    rec = board.requests[r["request_id"]]
    rec["approvals"].append(dict(rec["approvals"][0]))  # replay one signature
    board._save()
    assert not board.verify_sigs(r["request_id"])


def _route_body(path: str) -> str:
    m = re.search(r'@app\.(?:get|post)\("%s"\)\n(.*?)(?=\n@app\.|\Z)' % re.escape(path),
                  SERVER, re.S)
    assert m, path
    return m.group(1)


def test_released_copies_need_a_signed_in_owner():
    body = SERVER[SERVER.index("def _own_copy"):SERVER.index('@app.get("/api/file/users/{name}")')]
    assert 'raise HTTPException(401' in body
    assert 'startswith(ident["user"]' in body
    for path in ("/api/file/users/{name}", "/api/officer/view/{name}",
                 "/api/officer/view/{name}/{page}.png"):
        assert "os.path.join(USERS_DIR, _own_copy(token, name))" in _route_body(path)
    assert "reports require login" in _route_body("/api/file/reports/{name}")


def test_identity_comes_from_the_token_not_the_form():
    assert 'acting_as(ident, req.rid, "decrypt")' in _route_body("/api/decrypt")
    approve = _route_body("/api/escrow/approve")
    assert 'approve(req.request_id, ident["user"], req.password)' in approve
    assert "req.authority_user" not in approve
    assert "req.requester" not in _route_body("/api/escrow/request")
    assert "req.investigator" not in _route_body("/api/case/create")


def test_enroll_rejects_path_characters():
    assert "clean_rid(req.rid)" in _route_body("/api/enroll")


def test_reads_survive_node0_down(sys_tmp, demo_pdf):
    """Every trace used to read node0 directly: 500 once node0 was offline."""
    sys_tmp.enroll("B")
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    sys_tmp.distribute(doc, "B")
    sys_tmp.decrypt_and_mark(doc, "B")
    sys_tmp.ledger.set_node_state(0, False)
    assert sys_tmp.ledger.primary is not sys_tmp.ledger.nodes[0]
    assert sys_tmp.ledger.checkpoint()["sigs"]
    assert sys_tmp.ledger.export_checkpoint()["chain_length"] > 0


def test_second_trace_still_has_checkpoint_coverage(sys_tmp, demo_pdf):
    """The coverage seal looked at the FIRST attestation only, so the second
    officer's leak came back VERIFICATION_FAILED 'no checkpoint coverage'."""
    for rid in ("B", "C"):
        sys_tmp.enroll(rid)
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    for rid in ("B", "C"):
        sys_tmp.distribute(doc, rid)
    rb = sys_tmp.decrypt_and_mark(doc, "B")
    leak_b = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{rb['saved_as']}", "clean")
    with open(leak_b, "rb") as f:
        assert sys_tmp.trace_leak(f.read(), case_id="T1", release=dev_release(sys_tmp))["verdict"] == "ATTRIBUTED"
    rc = sys_tmp.decrypt_and_mark(doc, "C")
    leak_c = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{rc['saved_as']}", "clean")
    with open(leak_c, "rb") as f:
        t = sys_tmp.trace_leak(f.read(), case_id="T2", release=dev_release(sys_tmp))
    assert t["verdict"] == "ATTRIBUTED", t.get("verification_failures")
    assert t["best"]["recipient"] == "C"


def test_acting_for_another_officer_needs_their_password():
    """The Lab's ADMIN may act for an officer, but must never borrow that
    officer's signed-in (unlocked) session: only their password opens the keys."""
    body = _route_body("/api/decrypt")
    assert 'rid != ident["user"].upper() and not req.password' in body
    assert "HTTPException(423" in body
