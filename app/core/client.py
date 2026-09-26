"""TraceSeal officer client — the recipient-owned side (PROMPT_SIH §9-10).

TRUST BOUNDARY (enforced by tests/test_ownership.py, a static grep test):
  * ONLY this module may read storage/clients/<id>/ (private keys).
  * Authority/server modules (service, crypto, ledger, server, core2, cases,
    escrow, keys, policy, officers, rbac, audit, attacklab) must NEVER open
    client private-key files. They verify with PUBLIC keys only.
  * The UI must never display private keys.

Key custody: an officer's private keys exist on disk ONLY in
clients/<id>/keystore.json, sealed under the officer's password (scrypt +
AES-256-GCM). They are unlocked into process memory by the officer's own
sign-in (KeyVault, token lifetime) or for a single operation with the
password; without either, decryption is refused.

Demo reality (§10): one machine runs everything, so the officer client and
the station share a process; the separation is enforced by code, file layout
and tests, not hardware. Production moves this class onto the officer's
device / TPM / smartcard with zero protocol change: it consumes ciphertext
bytes and returns an attestation package.

Decrypt package produced here (steps 1-6 of §18):
  decaps → DEK → AES decrypt → fresh session_id → PN → watermark → ML-DSA sign.
The SERVER (service.py) only: gates (officer active, policy, key active),
appends the attestation to the ledger, waits for quorum ACK, co-signs the
station receipt — and only then stores/serves the marked copy (render gate).
"""
import base64
import json
import os
import secrets
import time

from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

from .crypto import (aes_gcm_decrypt, derive_pn, hkdf, pack_payload_v1,
                     pn_commitment)
from .watermark import mark_pdf

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLIENTS_DIR = os.path.join(ROOT, "storage", "clients")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def clients_dir(root: str = None) -> str:
    return os.path.join(root or ROOT, "storage", "clients")


def client_dir(rid: str, root: str = None) -> str:
    return os.path.join(clients_dir(root), rid.strip().upper()[:16])


UNLOCK_TTL = 8 * 3600  # matches the officer token lifetime


class KeystoreLocked(PermissionError):
    """The officer's keystore is sealed and has not been unlocked by them."""


def _keystore_path(rid: str, root: str = None) -> str:
    return os.path.join(client_dir(rid, root), "keystore.json")


def _pack(sk: bytes, dk: bytes) -> bytes:
    return json.dumps({"sk": _b64(sk), "dk": _b64(dk)}, sort_keys=True).encode()


def provision_sealed_keys(rid: str, sk: bytes, dk: bytes, pk: bytes, ek: bytes,
                          password: str, root: str = None) -> None:
    """Write the officer's keystore: public keys in clear, private keys ONLY
    sealed under the officer's password (scrypt + AES-256-GCM). No plaintext
    private key is ever written."""
    from .keys import seal_blob
    d = client_dir(rid, root)
    os.makedirs(d, exist_ok=True)
    path = _keystore_path(rid, root)
    with open(path + ".tmp", "w") as f:
        json.dump({"pk": _b64(pk), "ek": _b64(ek),
                   "sealed": seal_blob(_pack(sk, dk), password)}, f)
    os.replace(path + ".tmp", path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    VAULT.lock(rid, root)  # a new keystore invalidates any unlocked old keys


def has_keystore(rid: str, root: str = None) -> bool:
    return os.path.exists(_keystore_path(rid, root))


def _open_keystore(rid: str, password: str, root: str = None) -> dict:
    from .keys import open_blob
    try:
        with open(_keystore_path(rid, root)) as f:
            rec = json.load(f)
    except FileNotFoundError:
        raise KeystoreLocked(f"{rid} has no keystore: keys were never issued")
    try:
        priv = json.loads(open_blob(rec["sealed"], password or ""))
    except Exception:
        raise KeystoreLocked("password does not unlock this keystore")
    return {"sk": _unb64(priv["sk"]), "dk": _unb64(priv["dk"]),
            "pk": _unb64(rec["pk"]), "ek": _unb64(rec["ek"])}


def reseal_keystore(rid: str, old_password: str, new_password: str, root: str = None) -> None:
    k = _open_keystore(rid, old_password, root)
    provision_sealed_keys(rid, k["sk"], k["dk"], k["pk"], k["ek"], new_password, root)


class KeyVault:
    """Unlocked officer keys, in process memory only. The officer's own
    sign-in unlocks them for the token lifetime; sign-out, expiry, rotation or
    re-issue locks them again. Nothing here is ever persisted."""

    def __init__(self):
        self._keys = {}  # (root, rid) -> (keys, expires_at)

    @staticmethod
    def _k(rid: str, root: str = None):
        return (os.path.abspath(root or ROOT), rid.strip().upper()[:16])

    def unlock(self, rid: str, password: str, root: str = None, ttl: int = UNLOCK_TTL) -> None:
        self._keys[self._k(rid, root)] = (_open_keystore(rid, password, root), time.time() + ttl)

    def lock(self, rid: str, root: str = None) -> None:
        self._keys.pop(self._k(rid, root), None)

    def get(self, rid: str, root: str = None) -> dict:
        rec = self._keys.get(self._k(rid, root))
        if rec is None or rec[1] < time.time():
            self._keys.pop(self._k(rid, root), None)
            raise KeystoreLocked(f"{rid}'s keystore is locked: the officer must sign in")
        return rec[0]

    def is_unlocked(self, rid: str, root: str = None) -> bool:
        try:
            self.get(rid, root)
            return True
        except KeystoreLocked:
            return False


VAULT = KeyVault()


def migrate_plaintext_keys(root: str = None) -> dict:
    """Older builds wrote clients/<RID>/keys.json in PLAINTEXT and kept a sealed
    copy in the global keystore. Where the sealed copy exists it becomes the
    officer keystore and the plaintext file is removed. Plaintext without a
    sealed copy is never read again (those officers need keys re-issued)."""
    from .keys import _keystore
    moved, orphaned = [], []
    base = clients_dir(root)
    if not os.path.isdir(base):
        return {"moved": moved, "orphaned": orphaned}
    try:
        legacy_ks = _keystore()
    except Exception:
        legacy_ks = {}
    for rid in os.listdir(base):
        plain = os.path.join(base, rid, "keys.json")
        if not os.path.exists(plain):
            continue
        if has_keystore(rid, root):
            os.remove(plain)
            moved.append(rid)
            continue
        sealed = (legacy_ks.get(rid) or {}).get("sealed")
        if sealed:
            with open(plain) as f:
                pub = json.load(f)
            path = _keystore_path(rid, root)
            with open(path + ".tmp", "w") as f:
                json.dump({"pk": pub["pk"], "ek": pub["ek"], "sealed": sealed}, f)
            os.replace(path + ".tmp", path)
            os.remove(plain)
            moved.append(rid)
        else:
            orphaned.append(rid)
    return {"moved": moved, "orphaned": orphaned}


class OfficerClient:
    """Acts with the officer's own credential. Construct per operation —
    holds keys in memory only for the call duration."""

    def __init__(self, rid: str, root: str = None, password: str = None):
        """Keys come from the vault (unlocked by the officer's sign-in), or,
        when `password` is given, straight from the sealed keystore for this
        one operation. There is no other way to obtain them."""
        self.rid = rid.strip().upper()[:16]
        self.keys = (_open_keystore(self.rid, password, root) if password
                     else VAULT.get(self.rid, root))

    def decrypt_and_attest(self, ct_blob: bytes, wrapped: dict,
                           doc_hash: bytes, salt: bytes,
                           dpi: int = 150, alpha: float = None,
                           mode: str = None) -> dict:
        """Steps 1-6 of §18. Pure client-side: nothing leaves except the
        attestation package (marked PDF + payload + signature + commitment).
        The plaintext never touches server code paths."""
        from .watermark import OPS_MODE
        mode = OPS_MODE if mode is None else mode
        ss = ML_KEM_768.decaps(self.keys["dk"], _unb64(wrapped["kem_ct"]))
        wrap = bytes.fromhex(wrapped["dek_wrap"])
        dek = bytes(a ^ b for a, b in
                    zip(hkdf(ss, doc_hash + b"dek-wrap", 32), wrap))
        plain = aes_gcm_decrypt(dek, ct_blob)

        session_id = secrets.token_bytes(16)
        pn = derive_pn(ss, doc_hash, session_id)
        commit = pn_commitment(pn, salt)
        marked, stats = mark_pdf(plain, pn, None, dpi, alpha, mode)

        payload = pack_payload_v1(doc_hash, session_id, commit,
                                  int(time.time()))
        att_sig = ML_DSA_65.sign(self.keys["sk"], payload)
        return {
            "rid": self.rid,
            "marked_pdf": marked,
            "session_id": session_id.hex(),
            "pn_commit": commit.hex(),
            "payload": _b64(payload),
            "sig": _b64(att_sig),
            "client_ts": int(time.time()),
            "watermark": stats,
        }
