"""test_session.py — session PN uniqueness + payload canonical form (item 26)."""
from app.core.crypto import (derive_pn, pack_payload_v1, pn_commitment,
                             unpack_payload_v1)


def test_same_recipient_different_sessions_differ():
    ss, doc = bytes(range(32)), bytes(range(100, 132))
    pn1 = derive_pn(ss, doc, b"\x01" * 16)
    pn2 = derive_pn(ss, doc, b"\x02" * 16)
    assert pn1 != pn2


def test_different_recipients_differ():
    doc, sess = bytes(range(32)), b"\x07" * 16
    assert derive_pn(b"\x11" * 32, doc, sess) != derive_pn(b"\x22" * 32, doc, sess)


def test_deterministic_and_commitment_stable():
    ss, doc, sess = bytes(range(32)), bytes(range(32, 64)), b"\x09" * 16
    assert derive_pn(ss, doc, sess) == derive_pn(ss, doc, sess)
    salt = b"traceseal-pn-salt-v1"
    assert pn_commitment(derive_pn(ss, doc, sess), salt) == \
        pn_commitment(derive_pn(ss, doc, sess), salt)


def test_payload_canonical_90_bytes():
    p = pack_payload_v1(bytes(range(32)), bytes(range(16)),
                        bytes(range(32)), 1790000000)
    assert len(p) == 90
    d, s, c, ts, v = unpack_payload_v1(p)
    assert (d, s, c, ts, v) == (bytes(range(32)), bytes(range(16)),
                                bytes(range(32)), 1790000000, 1)
