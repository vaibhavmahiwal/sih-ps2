"""test_tracer.py — full leak→trace loop in isolation (items 8/10/26)."""
import io

import PIL.Image as PILImage


def _setup(sys_tmp, demo_pdf):
    for rid in ("A", "B"):
        sys_tmp.enroll(rid)
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    for rid in ("A", "B"):
        sys_tmp.distribute(doc, rid)
    return doc


def test_attributed_jpeg30(sys_tmp, demo_pdf):
    doc = _setup(sys_tmp, demo_pdf)
    r = sys_tmp.decrypt_and_mark(doc, "B")
    with open(f"{sys_tmp.users_dir}/{r['saved_as']}", "rb") as f:
        marked = f.read()
    leak = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{r['saved_as']}", "jpeg30")
    with open(leak, "rb") as f:
        t = sys_tmp.trace_leak(f.read(), case_id="T-JPEG")
    assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B"
    assert t["best"]["z"] >= 6.0
    assert t["proof_chain"]["attestation_signature"] == "VALID"


def test_screenshot_unattributed(sys_tmp, demo_pdf):
    doc = _setup(sys_tmp, demo_pdf)
    r = sys_tmp.decrypt_and_mark(doc, "B")
    leak = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{r['saved_as']}", "screenshot")
    with open(leak, "rb") as f:
        t = sys_tmp.trace_leak(f.read(), case_id="T-SC")
    assert t["verdict"] == "UNATTRIBUTED"


def test_two_sessions_distinct(sys_tmp, demo_pdf):
    doc = _setup(sys_tmp, demo_pdf)
    r1 = sys_tmp.decrypt_and_mark(doc, "B")
    r2 = sys_tmp.decrypt_and_mark(doc, "B")
    assert r1["session_id"] != r2["session_id"]
    assert len(sys_tmp.sessions[(doc, "B")]) == 2
    # §53 session records carry status + attestation + authoritative time
    s = sys_tmp.sessions[(doc, "B")][0]
    assert s["status"] == "CLOSED" and "attestation_seq" in s \
        and "authoritative_ts" in s


def test_verification_failed_on_broken_proof(sys_tmp, demo_pdf):
    """PROMPT_SIH §77: high z-score + INVALID proof → VERIFICATION_FAILED,
    never ATTRIBUTED."""
    import os
    doc = _setup(sys_tmp, demo_pdf)
    r = sys_tmp.decrypt_and_mark(doc, "B")
    # break the proof: swap the registered public key (forged identity)
    from dilithium_py.ml_dsa import ML_DSA_65
    rogue_pk, _ = ML_DSA_65.keygen()
    sys_tmp.authority.registry["B"]["pk"] = rogue_pk
    leak = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{r['saved_as']}", "jpeg30")
    with open(leak, "rb") as f:
        t = sys_tmp.trace_leak(f.read(), case_id="T-VF")
    assert t["verdict"] == "VERIFICATION_FAILED"
    assert t["proof_chain"]["attestation_signature"] == "INVALID"


def test_canonical_lifecycle_rows(sys_tmp, demo_pdf):
    """PROMPT_SIH §55: every decrypt leaves DECRYPTION_RELEASED; every
    trace leaves TRACE_STARTED (+ trace completion row)."""
    doc = _setup(sys_tmp, demo_pdf)
    r = sys_tmp.decrypt_and_mark(doc, "B")
    types = [x["type"] for x in sys_tmp.ledger.nodes[0].rows]
    assert "attest" in types and "DECRYPTION_RELEASED" in types
    rel = next(x for x in sys_tmp.ledger.nodes[0].rows
               if x["type"] == "DECRYPTION_RELEASED")
    import json
    assert json.loads(rel["payload"])["session_id"] == r["session_id"]
    leak = sys_tmp.simulate_leak(f"{sys_tmp.users_dir}/{r['saved_as']}", "jpeg30")
    with open(leak, "rb") as f:
        sys_tmp.trace_leak(f.read(), case_id="T-EV")
    types = [x["type"] for x in sys_tmp.ledger.nodes[0].rows]
    assert "TRACE_STARTED" in types and "trace" in types
