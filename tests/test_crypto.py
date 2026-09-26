"""test_crypto.py — KEM, signatures, Shamir escrow (item 26)."""
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

from app.core.crypto import shamir_combine, shamir_split


def test_kem_roundtrip():
    ek, dk = ML_KEM_768.keygen()
    ss, ct = ML_KEM_768.encaps(ek)
    assert len(ct) == 1088
    assert ML_KEM_768.decaps(dk, ct) == ss


def test_signature_verify_and_tamper_reject():
    pk, sk = ML_DSA_65.keygen()
    msg = b"canonical-90-byte-payload" + b"\x00" * 65
    sig = ML_DSA_65.sign(sk, msg)
    assert len(sig) == 3309
    assert ML_DSA_65.verify(pk, msg, sig)
    bad = bytearray(sig)
    bad[10] ^= 1
    assert not ML_DSA_65.verify(pk, msg, bytes(bad))


def test_shamir_2_of_3():
    secret = b"\x00\xff\x42" + bytes(range(29))
    shares = shamir_split(secret, 2, 3)
    assert len(shares) == 3
    assert shamir_combine([(1, shares[0]), (2, shares[1])]) == secret
    assert shamir_combine([(1, shares[0]), (3, shares[2])]) == secret
    assert shamir_combine([(2, shares[1]), (3, shares[2])]) == secret


def test_shamir_single_share_insufficient():
    secret = bytes(range(1, 33))
    shares = shamir_split(secret, 2, 3)
    assert shamir_combine([(1, shares[0])]) != secret
