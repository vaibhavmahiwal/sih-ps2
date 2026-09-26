"""test_officer_flow.py — officer SEND/RECEIVE/DECRYPT, PROMPT_SIH §14-18, §60-61."""
import pytest


@pytest.fixture
def crew(core_tmp):
    """Authority creates + enrolls officers A (sender) and B (receiver)."""
    core_tmp.create_officer("A", "Aarav", "Lieutenant", "AUTH")
    core_tmp.create_officer("B", "Bhavna", "Commander", "AUTH")
    core_tmp.enroll("A", password="a-pass")
    core_tmp.enroll("B", password="b-pass")
    # enrollment leaves keys sealed; each officer's sign-in unlocks them
    core_tmp.officer_login("A", "a-pass")
    core_tmp.officer_login("B", "b-pass")
    return core_tmp


def test_officer_login_keystore(crew):
    t = crew.officer_login("B", "b-pass")
    assert t["role"] == "OFFICER" and t["user"] == "B"
    with pytest.raises(PermissionError):
        crew.officer_login("B", "wrong-pass")


def test_send_receive_decrypt(crew, demo_pdf):
    doc = crew.send_document("A", "ops.pdf", demo_pdf, ["B"])["doc_id"]
    inbox = crew.inbox("B")
    assert [d["doc_id"] for d in inbox["received"]] == [doc]
    assert inbox["received"][0]["from"] == "A"
    assert inbox["received"][0]["status"] == "READY TO DECRYPT"
    # §52: received view leaks no recipient list
    assert "recipients" not in inbox["received"][0]
    assert [d["doc_id"] for d in crew.inbox("A")["sent"]] == [doc]
    d = crew.decrypt(doc, "B")
    assert "render_gate" in d and not d.get("denied")


def test_expired_officer_keeps_history_but_cannot_act(crew, demo_pdf):
    """PROMPT_SIH §60: expire after decrypt → old event still verifiable."""
    doc = crew.send_document("A", "ops.pdf", demo_pdf, ["B"])["doc_id"]
    crew.decrypt(doc, "B")
    crew.officers.officers["B"]["expires_at"] = 1.0  # force expiry
    crew.officers._save()
    d = crew.decrypt(doc, "B")
    assert d.get("denied") and d["code"] == "EXPIRED"
    with pytest.raises(PermissionError):
        crew.send_document("B", "x.pdf", demo_pdf, ["A"])
    # history intact: session + attest rows + escrow still resolve
    assert crew.sys.sessions[(doc, "B")]
    rows = [r for r in crew.sys.ledger.nodes[0].rows if r["type"] == "attest"]
    assert rows


def test_revoked_officer_restricted_history_kept(crew, demo_pdf):
    """PROMPT_SIH §61: revoke → future blocked, past intact."""
    doc = crew.send_document("A", "ops.pdf", demo_pdf, ["B"])["doc_id"]
    crew.decrypt(doc, "B")
    crew.revoke_officer("B", "AUTH", "suspected compromise")
    d = crew.decrypt(doc, "B")
    assert d.get("denied") and d["code"] in ("REVOKED", "EXPIRED")
    assert crew.sys.sessions[(doc, "B")]  # past sessions kept
    with pytest.raises(PermissionError):
        crew.send_document("B", "x.pdf", demo_pdf, ["A"])


def test_multi_recipient_sessions_distinct(crew, demo_pdf):
    """PROMPT_SIH §62: B×2 + C×1 → three distinct session watermarks."""
    crew.create_officer("C", "Chetan", "Captain", "AUTH")
    crew.enroll("C", password="c-pass")
    crew.officer_login("C", "c-pass")
    doc = crew.send_document("A", "ops.pdf", demo_pdf, ["B", "C"])["doc_id"]
    crew.decrypt(doc, "B")
    crew.decrypt(doc, "C")
    crew.decrypt(doc, "B")
    sids = [s["session_id"] for s in crew.sys.sessions[(doc, "B")]] + \
           [s["session_id"] for s in crew.sys.sessions[(doc, "C")]]
    assert len(set(sids)) == 3
