"""test_escrow.py — 2-of-3 custodian escrow (items 5/26, review fixes).

Each escrowed secret is Shamir-split; share i is sealed to custodian i. An
approval is one custodian's password unsealing their key: it signs the request
and opens their share. Two DIFFERENT custodians are needed to release.
"""
import json
import os
import secrets

import pytest

from app.core.crypto import Authority, CustodianLocked, dev_password
from app.core.escrow import EscrowBoard
from app.core.ledger import LedgerNetwork

PW = {u: dev_password(u) for u in ("authority", "authority_head", "admin")}


@pytest.fixture
def board(tmp_path, iso):
    auth = Authority()
    auth.escrow_ss("B", secrets.token_bytes(32), b"ek", None, "D1",
                   ss_extra=secrets.token_bytes(32))
    net = LedgerNetwork(auth, str(tmp_path / "ledger"))
    return EscrowBoard(auth, net, path=str(tmp_path / "escrow.json"))


def test_release_refused_before_approval(board):
    r = board.request("C1", "B", "D1", "investigator", "tracer needs ss")
    assert not board.release_authorized(r["request_id"])
    assert board.release_for_case("C1") is None


def test_two_custodians_release(board):
    r = board.request("C1", "B", "D1", "investigator", "tracer needs ss")
    board.approve(r["request_id"], "authority", PW["authority"])
    assert board.release_for_case("C1") is None      # one share is not enough
    out = board.approve(r["request_id"], "authority_head", PW["authority_head"])
    assert out["status"] == "APPROVED" and out["release_live"]
    rel = board.release_for_case("C1")
    ss, extra = rel.get("B", "D1")
    assert len(ss) == 32 and len(extra) == 32
    assert board.release_authorized(r["request_id"])


def test_wrong_password_opens_nothing(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    with pytest.raises(CustodianLocked):
        board.approve(r["request_id"], "authority", "not-the-password")
    assert board.view(r["request_id"])["approvals"] == []


def test_same_custodian_cannot_approve_twice(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.approve(r["request_id"], "authority", PW["authority"])
    with pytest.raises(ValueError):
        board.approve(r["request_id"], "authority", PW["authority"])


def test_non_custodian_cannot_approve(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    with pytest.raises(ValueError):
        board.approve(r["request_id"], "investigator", "investigator_pass")


def test_deny_blocks_release(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.deny(r["request_id"], "authority", "no justification")
    assert board.view(r["request_id"])["status"] == "DENIED"
    assert not board.release_authorized(r["request_id"])


def test_release_is_memory_only(board, tmp_path):
    """A restart (new board over the same files) keeps the signed approvals
    but not the secrets: two custodians must approve again."""
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.approve(r["request_id"], "authority", PW["authority"])
    board.approve(r["request_id"], "admin", PW["admin"])
    assert board.release_for_case("C1") is not None
    reborn = EscrowBoard(board.authority, board.ledger, path=board.path)
    assert reborn.verify_sigs(r["request_id"])
    assert reborn.release_for_case("C1") is None
    reborn.approve(r["request_id"], "authority", PW["authority"])
    reborn.approve(r["request_id"], "admin", PW["admin"])
    assert reborn.release_for_case("C1") is not None


def test_closing_a_case_forgets_the_release(board):
    r = board.request("C1", "B", "D1", "investigator", "x")
    board.approve(r["request_id"], "authority", PW["authority"])
    board.approve(r["request_id"], "authority_head", PW["authority_head"])
    assert board.drop_case("C1") == 1
    assert board.release_for_case("C1") is None


def test_no_plaintext_share_or_key_on_disk(board, tmp_path):
    """What the old layout leaked: all three shares side by side in meta.json
    and every authority private key in AUTn.json."""
    d = str(tmp_path / "authority")
    board.authority.save_split(d)
    meta = open(os.path.join(d, "meta.json")).read()
    assert '"data"' not in meta
    for n in (1, 2, 3):
        rec = json.load(open(os.path.join(d, f"AUT{n}.json")))
        assert "sk" not in rec and "dk" not in rec and "sealed" in rec
    # and the files alone cannot be turned into a release
    loaded = Authority.load_split(d)
    with pytest.raises(CustodianLocked):
        loaded.unseal_custodian("AUT1", "")


def test_changed_password_reseals_custodian(board):
    a = board.authority
    a.reseal_custodian("AUT1", PW["authority"], "a-much-longer-secret")
    with pytest.raises(CustodianLocked):
        a.unseal_custodian("AUT1", PW["authority"])
    a.unseal_custodian("AUT1", "a-much-longer-secret")


def test_legacy_plaintext_escrow_is_migrated(tmp_path):
    """An old install's meta.json with plaintext shares is re-sealed per
    custodian on load and still reconstructs to the same secret."""
    from app.core.crypto import hkdf, shamir_split
    d = str(tmp_path / "authority")
    os.makedirs(d)
    ss = secrets.token_bytes(32)
    shares = shamir_split(ss)
    legacy_entry = {"policy": "2-of-3", "doc_id": "D1", "rid": "B",
                    "shares": [{"x": i + 1, "data": s.hex()} for i, s in enumerate(shares)],
                    "check": hkdf(ss, b"escrow-check", 16).hex()}
    from dilithium_py.ml_dsa import ML_DSA_65
    from kyber_py.ml_kem import ML_KEM_768
    import base64
    ek, dk = ML_KEM_768.keygen()
    b64 = lambda b: base64.b64encode(b).decode()
    for n in (1, 2, 3):
        pk, sk = ML_DSA_65.keygen()
        json.dump({"id": f"AUT{n}", "pk": b64(pk), "sk": b64(sk), "ek": b64(ek), "dk": b64(dk)},
                  open(os.path.join(d, f"AUT{n}.json"), "w"))
    json.dump({"escrow": {"D1||B": {"sealed": json.dumps(legacy_entry), "policy": "2-of-3"}},
               "registry": {}}, open(os.path.join(d, "meta.json"), "w"))
    a = Authority.load_split(d)
    assert a.dk == dk  # the station vault key survives migration
    assert '"data"' not in a.escrow["D1||B"]["sealed"]
    from helpers import dev_release
    assert dev_release(a).get("B", "D1")[0] == ss


def test_concurrent_reads_do_not_lose_an_approval(tmp_path, iso):
    """Server endpoints run on a thread pool. A read that reloads the store
    while an approval is mid-way (unsealing, signing, ledger append) used to
    swap the dict under it, and the approval was saved away."""
    import threading
    import time as _t

    class SlowLedger:
        def append(self, *a, **k):
            _t.sleep(0.3)  # widen the window a real ledger append leaves open
            return {"ack": True}
    auth = Authority()
    auth.escrow_ss("B", secrets.token_bytes(32), b"ek", None, "D1")
    board = EscrowBoard(auth, SlowLedger(), path=str(tmp_path / "escrow.json"))
    r = board.request("C1", "B", "D1", "investigator", "x")
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            board.view()
    t = threading.Thread(target=reader)
    t.start()
    try:
        board.approve(r["request_id"], "authority", PW["authority"])
        board.approve(r["request_id"], "authority_head", PW["authority_head"])
    finally:
        stop.set()
        t.join()
    rec = board.view(r["request_id"])
    assert [a["user"] for a in rec["approvals"]] == ["authority", "authority_head"]
    assert rec["release_live"]
