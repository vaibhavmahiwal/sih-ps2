"""TraceSeal officer client — the recipient-owned side (PROMPT_SIH §9-10).

TRUST BOUNDARY (enforced by tests/test_ownership.py, a static grep test):
  * ONLY this module may read storage/clients/<id>/ (private keys).
  * Authority/server modules (service, crypto, ledger, server, core2, cases,
    escrow, keys, policy, officers, rbac, audit, attacklab) must NEVER open
    client private-key files. They verify with PUBLIC keys only.
  * The UI must never display private keys.

Demo reality (§10): one Mac runs everything, so the separation is LOGICAL
(code + file layout + tests), not physical. clients/ files are 0600 and the
keystore seals them under the officer's password. Production moves this
class onto the officer's device / TPM / smartcard with zero protocol change:
it consumes ciphertext bytes and returns an attestation package.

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


def migrate_legacy_user_file(users_path: str, rid: str, root: str = None) -> bool:
    """One-way migration of a legacy users/<RID>.json holding PRIVATE keys:
    move sk/dk into officer-owned clients/<RID>/, rewrite server file
    public-only. Returns True if a migration happened. Client-owned because
    only this module may handle private key files (§9)."""
    try:
        with open(users_path) as f:
            u = json.load(f)
    except Exception:
        return False
    if "sk" not in u or "dk" not in u:
        return False
    try:
        store_client_keys(rid, _unb64(u["sk"]), _unb64(u["dk"]),
                          _unb64(u["pk"]), _unb64(u["ek"]), root)
    except Exception:
        return False
    with open(users_path, "w") as f:
        json.dump({"pk": u["pk"], "ek": u["ek"],
                   "migrated_to_client_custody": True}, f)
    return True


def store_client_keys(rid: str, sk: bytes, dk: bytes, pk: bytes, ek: bytes,
                        root: str = None) -> None:
    """First provisioning: write the officer's private material into THEIR
    directory only (0600). Returns nothing sensitive."""
    d = client_dir(rid, root)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "keys.json"), "w") as f:
        json.dump({"sk": _b64(sk), "dk": _b64(dk),
                   "pk": _b64(pk), "ek": _b64(ek)}, f)
    os.chmod(os.path.join(d, "keys.json"), 0o600)


def seal_keys(rid: str, password: str, root: str = None) -> dict:
    """Officer-side keystore sealing: read OWN private keys, seal them under
    the officer's password (scrypt + AES-256-GCM). Server code calls this but
    never sees the material — it only gets back the status dict."""
    from .keys import wrap_user_private_key
    ck = load_client_keys(rid, root)
    return wrap_user_private_key(rid, ck["sk"], ck["dk"], password)


def load_client_keys(rid: str, root: str = None) -> dict:
    """Officer-side only: read back private keys. Raises KeyError if absent."""
    with open(os.path.join(client_dir(rid, root), "keys.json")) as f:
        u = json.load(f)
    return {"sk": _unb64(u["sk"]), "dk": _unb64(u["dk"]),
            "pk": _unb64(u["pk"]), "ek": _unb64(u["ek"])}


class OfficerClient:
    """Acts with the officer's own credential. Construct per operation —
    holds keys in memory only for the call duration."""

    def __init__(self, rid: str, root: str = None):
        self.rid = rid.strip().upper()[:16]
        self.keys = load_client_keys(self.rid, root)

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
