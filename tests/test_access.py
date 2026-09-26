"""test_replay.py + test_revocation.py + test_rbac.py — items 4/6/21/26."""
import pytest

from helpers import signed_in


def test_replay_duplicate_rejected(core_tmp):
    first = core_tmp.check_replay("cGF5", "c2ln")
    assert first["ok"]
    dup = core_tmp.check_replay("cGF5", "c2ln")
    assert not dup["ok"] and "REPLAY" in dup["why"]


def test_revoked_recipient_rejected(core_tmp, demo_pdf):
    signed_in(core_tmp, "B")
    doc = core_tmp.sys.upload_document("p.pdf", demo_pdf)["doc_id"]
    core_tmp.sys.distribute(doc, "B")
    core_tmp.set_policy(doc, {"classification": "SECRET",
                              "allowed_recipients": ["B"],
                              "valid_from": 0, "valid_until": 9999999999,
                              "max_sessions": 0})
    assert not core_tmp.decrypt(doc, "B").get("denied")
    core_tmp.revoke("B", "key compromise")
    d = core_tmp.decrypt(doc, "B")
    assert d.get("denied") and d["code"] == "REVOKED"


def test_rotation_keeps_history(core_tmp):
    signed_in(core_tmp, "B")
    core_tmp.rotate_key("B", "scheduled")
    core_tmp.rotate_key("B", "scheduled")
    kinds = [k["status"] for k in core_tmp.keys_view()["B"]]
    assert kinds == ["REVOKED", "REVOKED", "ACTIVE"]


def test_archive_requires_revoke_first(core_tmp):
    signed_in(core_tmp, "B")
    with pytest.raises(ValueError):
        core_tmp.keyreg.archive("B")
    core_tmp.revoke("B", "done")
    assert core_tmp.keyreg.archive("B")["archived"] == 1


def test_rbac_separation(core_tmp):
    from app.core import rbac
    adm = rbac.login("admin", "admin_pass")["token"]
    rec = rbac.login("recipient_b", "recipient_b_pass")["token"]
    rbac.require(adm, "trace")  # owner: all permissions
    with pytest.raises(PermissionError):
        rbac.require(rec, "trace")  # recipients cannot trace
    with pytest.raises(PermissionError):
        rbac.require(rec, "enroll")
    with pytest.raises(PermissionError):
        rbac.login("admin", "wrong")
