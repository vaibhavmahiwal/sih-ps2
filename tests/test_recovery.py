"""test_recovery.py — DR drill, checkpoint export, session log, keystore (items 18/19/22/7/26)."""
from app.core.keys import (has_sealed_keys, open_blob, seal_blob,
                           unwrap_user_private_key)


def test_automated_recovery(core_tmp, demo_pdf):
    core_tmp.sys.enroll("A")
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    core_tmp.sys.distribute(doc, "A")
    r = core_tmp.recovery_test()
    assert r["ok"] and len(r["steps"]) == 5


def test_checkpoint_export_file(core_tmp, demo_pdf):
    import json
    import os
    core_tmp.sys.enroll("A")
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    core_tmp.sys.distribute(doc, "A")
    out = core_tmp.checkpoint_export()
    assert {"sequence", "merkle_root", "authority_signatures"} <= set(out)
    f = os.path.join(core_tmp.sys.root, "storage", "checkpoints",
                     f"checkpoint_{out['sequence']:06d}.json")
    assert os.path.exists(f) and json.load(open(f))["merkle_root"] == out["merkle_root"]


def test_session_lifecycle_logged(core_tmp, demo_pdf):
    core_tmp.enroll("B")
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    core_tmp.sys.distribute(doc, "B")
    d = core_tmp.decrypt(doc, "B")
    steps = [s["step"] for s in core_tmp.session_log[d["session_id"]]["lifecycle"]]
    assert steps == ["SESSION_CREATED", "KEY_DERIVED", "DOCUMENT_DECRYPTED",
                     "WATERMARK_GENERATED", "DOCUMENT_RENDERED",
                     "ATTESTATION_SIGNED", "LEDGER_COMMITTED", "SESSION_CLOSED"]


def test_keystore_seal_roundtrip():
    sealed = seal_blob(b"sixteen-bytes-xx", "correct horse")
    assert open_blob(sealed, "correct horse") == b"sixteen-bytes-xx"
    try:
        open_blob(sealed, "wrong")
        assert False, "wrong password must fail"
    except ValueError:
        pass


def test_enroll_seals_keys(core_tmp):
    core_tmp.enroll("B", password="b-secret")
    assert has_sealed_keys("B")
    sk, dk = unwrap_user_private_key("B", "b-secret")
    assert len(sk) and len(dk)
