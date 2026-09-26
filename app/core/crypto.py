"""TraceSeal crypto core — REAL post-quantum crypto (no simulation).

ML-KEM-768 (FIPS 203) key encapsulation, ML-DSA-65 (FIPS 204) signatures,
HKDF-SHA256 watermark derivation, canonical fixed-width payloads, and a
Shamir 2-of-3 escrow for authority-side ss_i custody (review BUG 1 fix).
"""
import hashlib
import hmac
import secrets
import struct
import time

from Crypto.Cipher import AES
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

SHA3 = lambda b: hashlib.sha3_256(b).digest()
SHA256 = lambda b: hashlib.sha256(b).digest()


def hkdf(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"TraceSeal-v3.1") -> bytes:
    """HKDF-SHA256 (RFC 5869)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def derive_pn(ss: bytes, doc_hash: bytes, session_id: bytes) -> bytes:
    """PN_i,s = HKDF(ss_i, doc_hash || session_id) — the per-recipient, per-session pattern."""
    return hkdf(ss, doc_hash + session_id, 32)


def pn_commitment(pn: bytes, salt: bytes) -> bytes:
    """Ledger-visible commitment. Salt is a domain separator, not a secret."""
    return SHA256(pn + salt)


def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    c = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(plaintext)
    return nonce + tag + ct


def aes_gcm_decrypt(key: bytes, blob: bytes) -> bytes:
    nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)


# ---------------------------------------------------------------- payloads
PAYLOAD_V1 = struct.Struct("<32s16s32sQH")  # 90 bytes, little-endian


def pack_payload_v1(doc_hash: bytes, session_id: bytes, pn_commit: bytes,
                    client_ts: int, version: int = 1) -> bytes:
    """Canonical 90-byte fixed-width little-endian attestation payload.
    doc_hash[32] || session_id[16] || pn_commit[32] || client_ts[u64] || version[u16]"""
    return PAYLOAD_V1.pack(doc_hash, session_id, pn_commit, client_ts, version)


def unpack_payload_v1(p: bytes):
    return PAYLOAD_V1.unpack(p)


def pack_station_binds(doc_hash: bytes, session_id: bytes, pn_commit: bytes,
                       appended_at: int, seq: int) -> bytes:
    """96-byte canonical binds co-signed by the station (payload v2):
    doc_hash[32] || session_id[16] || pn_commit[32] || appended_at[u64] || seq[u64]"""
    return struct.pack("<32s16s32sQQ", doc_hash, session_id, pn_commit, appended_at, seq)


# ---------------------------------------------------------------- DEK seal (at-rest wrap)
DEK_INFO = b"traceseal-dek-wrap-v1"


def seal_dek(dek: bytes, ek: bytes):
    """Wrap the random content DEK under the AUTHORITY's ML-KEM key.
    Returns (ss_a, ct_a, wrap_a): the .dek file on disk stores ct_a + wrap_a
    only — it is inert without the authority decapsulation key OR a 2-of-3
    escrow release of ss_a. A stolen ciphertext + .dek file no longer yields
    the document."""
    ss, ct = ML_KEM_768.encaps(ek)
    wrap = bytes(a ^ b for a, b in zip(hkdf(ss, DEK_INFO, len(dek)), dek))
    return ss, ct, wrap


def open_dek(dk: bytes, ct: bytes, wrap: bytes) -> bytes:
    """Authority-side unwrap: decapsulate with the authority key, un-XOR the DEK."""
    ss = ML_KEM_768.decaps(dk, ct)
    return bytes(a ^ b for a, b in zip(hkdf(ss, DEK_INFO, len(wrap)), wrap))


# ---------------------------------------------------------------- Shamir 2-of-3 (GF(251))
# Byte encoding: v = byte + 1 (1..250); 0 is never a valid encoding, so a zero
# secret byte reconstructs unambiguously. Constant (non-random) x-coordinates
# keep the Lagrange denominators fixed and invertible.
_P = 251


def _gf_inv(a: int) -> int:
    return pow(a % _P, _P - 2, _P)


def shamir_split(secret: bytes, threshold: int = 2, n: int = 3) -> list:
    """Split `secret` into n shares; any `threshold` reconstruct.
    Each byte is split into two 4-bit nibbles (+1 -> 1..17), well inside GF(251),
    so EVERY secret byte value round-trips exactly (a raw byte can hit 250+).
    Every nibble gets its OWN random polynomial: with one coefficient shared
    across the secret, a single share leaks it (251 guesses, checked against
    the 1..17 range of every nibble) and with it the whole secret."""
    shares = [bytearray() for _ in range(n)]
    for byte in secret:
        for v in (byte >> 4, byte & 0x0F):
            v += 1  # 1..17
            poly = [v] + [secrets.randbelow(_P) for _ in range(threshold - 1)]
            for j in range(1, n + 1):
                y = 0
                for k, c in enumerate(poly):
                    y = (y + c * pow(j, k, _P)) % _P
                shares[j - 1].append(y)  # field element 0..250 fits a byte
    return [bytes(s) for s in shares]


def shamir_combine(share_pairs: list) -> bytes:
    """share_pairs: [(x:int, bytes), ...], len >= threshold. Lagrange at x=0."""
    length = len(share_pairs[0][1])
    vals = []
    for idx in range(length):
        acc = 0
        for i, (xi, data_i) in enumerate(share_pairs):
            yi = data_i[idx]  # stored value IS the GF(251) element
            num, den = 1, 1
            for j, (xj, _) in enumerate(share_pairs):
                if j == i:
                    continue
                num = (num * (-xj)) % _P
                den = (den * (xi - xj)) % _P
            acc = (acc + yi * num * _gf_inv(den)) % _P
        vals.append((acc - 1) & 0xFF)
    out = bytearray(len(vals) // 2)
    for i in range(0, len(vals) - 1, 2):
        out[i // 2] = ((vals[i] & 0xF) << 4) | (vals[i + 1] & 0xF)
    return bytes(out)


# ---------------------------------------------------------------- Authority
class Authority:
    """Sender/authority: 3 ML-DSA-65 keypairs, per-recipient KEM encaps + escrow.

    Escrow is keyed by "doc_id||rid" (per-document ss). Legacy installs keyed
    escrow by bare rid — both are read for backward compatibility.
    """

    def __init__(self):
        self.keys = []  # [(id, pk, sk)]
        for i in range(3):
            pk, sk = ML_DSA_65.keygen()
            self.keys.append((f"AUT{i+1}", pk, sk))
        self.pks = {aid: pk for aid, pk, _ in self.keys}
        # authority KEM keypair: seals every content DEK at rest (the .dek file
        # is ciphertext; the unwrapping key lives here / on an HSM in production)
        self.ek, self.dk = ML_KEM_768.keygen()
        self.escrow = {}          # "doc||rid" or legacy "rid" -> {"sealed":..., "policy":...}
        self.registry = {}        # recipient_id -> {"pk":..., "ek":..., "status":...}

    # -- persistence -----------------------------------------------------
    def to_dict(self) -> dict:
        import base64
        b64 = lambda b: base64.b64encode(b).decode()
        return {
            "keys": [{"id": aid, "pk": b64(pk), "sk": b64(sk)} for aid, pk, sk in self.keys],
            "ek": b64(self.ek), "dk": b64(self.dk),
            "escrow": self.escrow,
            "registry": {rid: {"pk": b64(v["pk"]), "ek": b64(v["ek"]),
                               "status": v.get("status", "ACTIVE")}
                         for rid, v in self.registry.items()},
        }

    @classmethod
    def from_dict(cls, d: dict):
        import base64
        unb64 = lambda s: base64.b64decode(s)
        obj = cls.__new__(cls)
        obj.keys = [(k["id"], unb64(k["pk"]), unb64(k["sk"])) for k in d.get("keys", [])]
        if not obj.keys:  # corrupt/empty -> regenerate
            obj.__init__()
            return obj
        obj.pks = {aid: pk for aid, pk, _ in obj.keys}
        if d.get("ek") and d.get("dk"):
            obj.ek, obj.dk = unb64(d["ek"]), unb64(d["dk"])
        else:
            obj.ek, obj.dk = ML_KEM_768.keygen()
        obj.escrow = d.get("escrow", {})
        obj.registry = {rid: {"pk": unb64(v["pk"]), "ek": unb64(v["ek"]),
                              "status": v.get("status", "ACTIVE")}
                        for rid, v in d.get("registry", {}).items()}
        return obj

    # -- split-file persistence (§31): one key file per authority ---------
    def save_split(self, auth_dir: str) -> None:
        """Write AUT1.json/AUT2.json/AUT3.json (0600, key material only) plus
        meta.json (escrow + registry, no private keys). Separate files so the
        three authorities CAN live on separate hardware/HSMs; separate
        permissions per file are set where practical."""
        import base64
        import json as _json
        import os as _os
        _os.makedirs(auth_dir, exist_ok=True)
        b64 = lambda b: base64.b64encode(b).decode()
        for aid, pk, sk in self.keys:
            p = _os.path.join(auth_dir, f"{aid}.json")
            tmp = p + ".tmp"
            with open(tmp, "w") as f:
                _json.dump({"id": aid, "pk": b64(pk), "sk": b64(sk),
                            "ek": b64(self.ek), "dk": b64(self.dk)}, f)
            _os.replace(tmp, p)
            try:
                _os.chmod(p, 0o600)
            except Exception:
                pass
        mp = _os.path.join(auth_dir, "meta.json")
        tmp = mp + ".tmp"
        with open(tmp, "w") as f:
            _json.dump({"escrow": self.escrow,
                        "registry": {rid: {"pk": b64(v["pk"]), "ek": b64(v["ek"]),
                                           "status": v.get("status", "ACTIVE")}
                                     for rid, v in self.registry.items()}}, f)
        _os.replace(tmp, mp)

    @classmethod
    def load_split(cls, auth_dir: str):
        """Load from split files; returns None when absent/incomplete."""
        import base64
        import json as _json
        import os as _os
        unb64 = lambda s: base64.b64decode(s)
        keys = []
        ek = dk = None
        for i in (1, 2, 3):
            p = _os.path.join(auth_dir, f"AUT{i}.json")
            if not _os.path.exists(p):
                return None
            try:
                d = _json.load(open(p))
                keys.append((d["id"], unb64(d["pk"]), unb64(d["sk"])))
                ek, dk = unb64(d["ek"]), unb64(d["dk"])
            except Exception:
                return None
        obj = cls.__new__(cls)
        obj.keys = keys
        obj.pks = {aid: pk for aid, pk, _ in keys}
        obj.ek, obj.dk = ek, dk
        mp = _os.path.join(auth_dir, "meta.json")
        try:
            m = _json.load(open(mp))
        except Exception:
            m = {}
        obj.escrow = m.get("escrow", {})
        obj.registry = {rid: {"pk": unb64(v["pk"]), "ek": unb64(v["ek"]),
                              "status": v.get("status", "ACTIVE")}
                        for rid, v in m.get("registry", {}).items()}
        return obj

    @staticmethod
    def _escrow_key(recipient_id: str, doc_id: str = None) -> str:
        return f"{doc_id}||{recipient_id}" if doc_id else recipient_id

    # -- signatures ------------------------------------------------------
    def sign_checkpoint(self, root_hash: bytes, up_to_seq: int) -> dict:
        import base64
        binds = root_hash + struct.pack("<Q", up_to_seq)
        sigs = []
        for aid, _, sk in self.keys[:2]:  # 2-of-3: first two sign
            sigs.append({"id": aid, "sig": base64.b64encode(ML_DSA_65.sign(sk, binds)).decode()})
        return {"root": root_hash.hex(), "up_to_seq": up_to_seq, "sigs": sigs}

    def verify_checkpoint_with(self, cp: dict) -> int:
        import base64
        binds = bytes.fromhex(cp["root"]) + struct.pack("<Q", cp["up_to_seq"])
        # count DISTINCT authorities: one stolen key submitted twice scores 1.
        signers = set()
        for s in cp["sigs"]:
            sig = s["sig"]
            if isinstance(sig, str):
                try:
                    sig = base64.b64decode(sig)
                except Exception:
                    continue
            if s["id"] in signers or s["id"] not in self.pks:
                continue
            if ML_DSA_65.verify(self.pks[s["id"]], binds, sig):
                signers.add(s["id"])
        return len(signers)

    def forge_checkpoint_single_key(self, root_hash: bytes, up_to_seq: int, stolen_idx: int = 0) -> dict:
        """Attack sim: one stolen key + one rogue (unregistered) key."""
        import base64
        aid, _, sk = self.keys[stolen_idx]
        binds = root_hash + struct.pack("<Q", up_to_seq)
        return {"root": root_hash.hex(), "up_to_seq": up_to_seq,
                "sigs": [{"id": aid, "sig": base64.b64encode(ML_DSA_65.sign(sk, binds)).decode()},
                         {"id": "ROGUE", "sig": base64.b64encode(secrets.token_bytes(3309)).decode()}]}

    # -- escrow (review BUG 1) -------------------------------------------
    def escrow_ss(self, recipient_id: str, ss: bytes, ek: bytes, pk: bytes = None,
                  doc_id: str = None, ss_extra: bytes = None):
        """Seal `ss` (and optionally `ss_extra`, e.g. the DEK-seal secret for the
        same doc) under Shamir 2-of-3. pk=None entries (DEK seals) do not touch
        the recipient registry."""
        shares = shamir_split(ss, 2, 3)
        sealed = {
            "policy": "2-of-3",
            "shares": [{"x": i + 1, "data": s.hex()} for i, s in enumerate(shares)],
            "check": hkdf(ss, b"escrow-check", 16).hex(),
            "sealed_at": time.time(),
            "doc_id": doc_id,
            "rid": recipient_id,
        }
        if ss_extra is not None:
            sealed["extra"] = [s.hex() for s in shamir_split(ss_extra, 2, 3)]
            sealed["extra_check"] = hkdf(ss_extra, b"escrow-check", 16).hex()
        import json
        key = self._escrow_key(recipient_id, doc_id)
        self.escrow[key] = {"sealed": json.dumps(sealed), "policy": "2-of-3"}
        # keep legacy bare-rid pointer for single-doc installs
        if doc_id:
            self.escrow[recipient_id] = self.escrow[key]
        if pk is not None:
            self.registry[recipient_id] = {"pk": pk, "ek": ek, "status": "ACTIVE"}

    def escrow_release(self, recipient_id: str, authorized_by: str, case_id: str,
                       doc_id: str = None) -> bytes:
        """Reconstruct ss_i from any 2 of 3 shares (2-of-3 policy).
        Also reconstructs the escrowed `extra` secret when present (the DEK-seal
        secret rides in the same Shamir envelope — improvement #1b).
        Caller MUST write an audit row — see service.trace_leak()."""
        import json
        key = self._escrow_key(recipient_id, doc_id)
        rec = self.escrow.get(key) or self.escrow.get(recipient_id)
        if rec is None:
            raise KeyError(f"no escrow for {key}")
        sealed = json.loads(rec["sealed"])
        pairs = [(s["x"], bytes.fromhex(s["data"])) for s in sealed["shares"]]
        ss = shamir_combine(pairs[:2])
        assert hkdf(ss, b"escrow-check", 16).hex() == sealed["check"], "escrow corruption"
        ss_extra = None
        if sealed.get("extra"):
            ex_pairs = [(i + 1, bytes.fromhex(h)) for i, h in enumerate(sealed["extra"])]
            ss_extra = shamir_combine(ex_pairs[:2])
        return ss, ss_extra

    def escrow_extra_check(self, recipient_id: str, doc_id: str = None):
        """Stored escrow-check of the `extra` secret (DEK-seal), or None."""
        import json
        rec = self.escrow.get(self._escrow_key(recipient_id, doc_id))
        if not rec:
            return None
        try:
            return json.loads(rec["sealed"]).get("extra_check")
        except Exception:
            return None

    # -- KEM ---------------------------------------------------------------
    def encaps_for(self, recipient_id: str, doc_id: str = None):
        """Authority-side encapsulation; ss is escrowed (2-of-3), ct goes to recipient."""
        ek = self.registry[recipient_id]["ek"]
        ss, ct = ML_KEM_768.encaps(ek)  # kyber-py returns (shared_secret, ct)
        self.escrow_ss(recipient_id, ss, ek, self.registry[recipient_id]["pk"], doc_id)
        return ss, ct
