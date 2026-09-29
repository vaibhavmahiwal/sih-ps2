"""TraceSeal key lifecycle + encrypted private-key keystore.

Lifecycle: GENERATED → ENROLLED → ACTIVE → ROTATION_PENDING → REVOKED → ARCHIVED
Rotation keeps historical attestations verifiable against the OLD public key.

Keystore: private keys are stored ENCRYPTED (base64 ≠ encryption!):
  user password → scrypt KDF → key-encryption key → AES-256-GCM → blob
Production roadmap: TPM / Secure Enclave / HSM / hardware tokens.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from Crypto.Cipher import AES
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

from . import audit
from .storelock import serialized

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEYSTORE = os.path.join(ROOT, "storage", "keystore.json")
LIFECYCLE = ("GENERATED", "ENROLLED", "ACTIVE", "ROTATION_PENDING", "REVOKED", "ARCHIVED")


# ------------------------------------------------------------------ keystore
def _keystore() -> dict:
    if os.path.exists(KEYSTORE):
        with open(KEYSTORE) as f:
            return json.load(f)
    return {}


def _save_ks(ks: dict) -> None:
    os.makedirs(os.path.dirname(KEYSTORE), exist_ok=True)
    tmp = KEYSTORE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(ks, f)
    os.replace(tmp, KEYSTORE)
    try:
        os.chmod(KEYSTORE, 0o600)
    except Exception:
        pass


def _derive_kek(password: str, salt: bytes) -> bytes:
    # pycryptodome scrypt: hashlib.scrypt is absent on macOS LibreSSL builds.
    from Crypto.Protocol.KDF import scrypt as _scrypt
    return _scrypt(password.encode(), salt, 32, N=2**15, r=8, p=2)


def seal_blob(plain: bytes, password: str) -> dict:
    """password → scrypt → KEK → AES-256-GCM(plain). Returns storable dict."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_kek(password, salt)
    c = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(plain)
    return {"kdf": "scrypt-n2^15-r8-p2", "salt": salt.hex(),
            "nonce": nonce.hex(), "ct": (ct + tag).hex()}


def open_blob(sealed: dict, password: str) -> bytes:
    key = _derive_kek(password, bytes.fromhex(sealed["salt"]))
    blob = bytes.fromhex(sealed["ct"])
    ct, tag = blob[:-16], blob[-16:]
    return AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(sealed["nonce"])) \
        .decrypt_and_verify(ct, tag)


def wrap_user_private_key(rid: str, sk: bytes, dk: bytes, password: str) -> dict:
    """Encrypt a recipient's private keys under their password; store sealed."""
    ks = _keystore()
    ks[rid] = {"sealed": seal_blob(json.dumps(
        {"sk": base64.b64encode(sk).decode(), "dk": base64.b64encode(dk).decode()},
        sort_keys=True).encode(), password)}
    _save_ks(ks)
    audit.record("KEYSTORE_UNLOCKED", rid, action="private keys sealed under password")
    return {"rid": rid, "sealed": True, "kdf": "scrypt", "cipher": "AES-256-GCM"}


def unwrap_user_private_key(rid: str, password: str):
    """Decrypt → (sk, dk). Raises ValueError on wrong password."""
    ks = _keystore()
    if rid not in ks:
        raise KeyError(f"no sealed keys for {rid}")
    data = json.loads(open_blob(ks[rid]["sealed"], password))
    return base64.b64decode(data["sk"]), base64.b64decode(data["dk"])


def has_sealed_keys(rid: str) -> bool:
    return rid in _keystore()


# ------------------------------------------------------------------ lifecycle
@serialized
class KeyRegistry:
    """Per-recipient key history with explicit lifecycle states.

    key_id format:  <RID>-K<v>   (v increments on rotation)
    Historical attestations stay verifiable: REVOKED/ARCHIVED public keys are
    retained and lookup_by_seq can resolve the key that was ACTIVE at any seq.
    """

    def __init__(self, path: str = None):
        self.path = path or os.path.join(ROOT, "storage", "key_registry.json")
        self.reg = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.reg = json.load(f)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.reg, f)
        os.replace(tmp, self.path)

    # -- enrollment ------------------------------------------------------
    def enroll(self, rid: str, pk: bytes, ek: bytes) -> dict:
        """First key for a recipient, or rotate: old key → REVOKED, new → ACTIVE."""
        self._load()  # cross-process freshness: file is source of truth
        entry = self.reg.setdefault(rid, {"keys": [], "reason": None})
        for k in entry["keys"]:
            if k["status"] == "ACTIVE":
                raise ValueError(f"{rid} already has an ACTIVE key — rotate instead")
        v = len(entry["keys"]) + 1
        rec = {
            "key_id": f"{rid}-K{v}", "version": v,
            "pk": base64.b64encode(pk).decode(), "ek": base64.b64encode(ek).decode(),
            "status": "ACTIVE", "created": time.time(), "activated": time.time(),
            "revoked": None, "reason": None,
        }
        entry["keys"].append(rec)
        self._save()
        audit.record("KEY_GENERATED", rid, key_id=rec["key_id"])
        audit.record("KEY_ROTATED" if v > 1 else "ADMIN_ACTION", rid,
                     key_id=rec["key_id"], status="ENROLLED→ACTIVE")
        return rec

    # -- state transitions -------------------------------------------------
    def rotate(self, rid: str, new_pk: bytes, new_ek: bytes, reason: str = "scheduled rotation") -> dict:
        """ACTIVE → REVOKED (kept for historical verify) + new ACTIVE key."""
        self._load()  # cross-process freshness: file is source of truth
        entry = self.reg.get(rid)
        if not entry:
            raise KeyError(f"unknown recipient {rid}")
        old = self.active(rid)
        if old:
            old["status"] = "REVOKED"
            old["revoked"] = time.time()
            old["reason"] = f"rotated: {reason}"
            self._save()  # persist BEFORE enroll(): enroll reloads from disk
        rec = self.enroll(rid, new_pk, new_ek)
        audit.record("KEY_ROTATED", rid, old=old["key_id"] if old else None,
                     new=rec["key_id"], reason=reason)
        return rec

    def revoke(self, rid: str, reason: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        active = self.active(rid)
        if not active:
            raise KeyError(f"no ACTIVE key for {rid}")
        active["status"] = "REVOKED"
        active["revoked"] = time.time()
        active["reason"] = reason
        self._save()
        audit.record("KEY_REVOKED", rid, key_id=active["key_id"], reason=reason)
        audit.record("RECIPIENT_REVOKED", rid, key_id=active["key_id"])
        return active

    def archive(self, rid: str) -> dict:
        """REVOKED → ARCHIVED: keys leave the lookup set but their public
        halves stay on disk forever, so historical attestations verify."""
        self._load()  # cross-process freshness: file is source of truth
        entry = self.reg.get(rid)
        if not entry:
            raise KeyError(f"unknown recipient {rid}")
        if any(k["status"] == "ACTIVE" for k in entry["keys"]):
            raise ValueError(f"{rid} still has an ACTIVE key — revoke first")
        n = 0
        for k in entry["keys"]:
            if k["status"] == "REVOKED":
                k["status"] = "ARCHIVED"
                n += 1
        if not n:
            raise ValueError(f"{rid} has no REVOKED keys to archive")
        self._save()
        audit.record("ADMIN_ACTION", rid, action="keys_archived", count=n)
        return {"rid": rid, "archived": n}

    # -- lookups -----------------------------------------------------------
    def active(self, rid: str):
        self._load()  # cross-process freshness: file is source of truth
        for k in self.reg.get(rid, {}).get("keys", []):
            if k["status"] == "ACTIVE":
                return k
        return None

    def key_by_id(self, key_id: str):
        self._load()  # cross-process freshness: file is source of truth
        for rid, entry in self.reg.items():
            for k in entry["keys"]:
                if k["key_id"] == key_id:
                    return rid, k
        return None, None

    def verify_pk_for(self, rid: str, pk: bytes) -> bool:
        """True if pk is ANY registered key of rid (historical attestations
        verify against REVOKED and ARCHIVED keys too)."""
        self._load()  # cross-process freshness: file is source of truth
        for k in self.reg.get(rid, {}).get("keys", []):
            if k["status"] in ("ACTIVE", "REVOKED", "ROTATION_PENDING", "ARCHIVED"):
                if base64.b64decode(k["pk"]) == pk:
                    return True
        return False

    def is_active_recipient(self, rid: str) -> bool:
        self._load()  # cross-process freshness: file is source of truth
        return self.active(rid) is not None

    def view(self) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        out = {}
        for rid, e in self.reg.items():
            out[rid] = [{"key_id": k["key_id"], "status": k["status"],
                         "created": k["created"], "revoked": k["revoked"],
                         "reason": k["reason"]} for k in e["keys"]]
        return out

    # -- reseed from an existing live Authority registry (migration path) ---
    def adopt(self, rid: str, pk: bytes, ek: bytes) -> dict:
        """Adopt an already-enrolled key without generating a new one."""
        self._load()  # cross-process freshness: file is source of truth
        entry = self.reg.setdefault(rid, {"keys": [], "reason": None})
        if any(base64.b64decode(k["pk"]) == pk for k in entry["keys"]):
            return self.active(rid) or entry["keys"][-1]
        v = len(entry["keys"]) + 1
        rec = {"key_id": f"{rid}-K{v}", "version": v,
               "pk": base64.b64encode(pk).decode(), "ek": base64.b64encode(ek).decode(),
               "status": "ACTIVE", "created": time.time(), "activated": time.time(),
               "revoked": None, "reason": "adopted from legacy registry"}
        entry["keys"].append(rec)
        self._save()
        return rec
