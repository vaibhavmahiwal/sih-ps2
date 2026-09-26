"""TraceSeal crypto core — REAL post-quantum crypto (no simulation).

ML-KEM-768 (FIPS 203) key encapsulation, ML-DSA-65 (FIPS 204) signatures,
HKDF-SHA256 watermark derivation, canonical fixed-width payloads, and a
Shamir 2-of-3 escrow whose shares are sealed to three separate custodians.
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


# ---------------------------------------------------------------- Authority custody
# Three escrow custodians, one per authority account. Each custodian holds an
# ML-DSA-65 key (approvals) and an ML-KEM-768 key (share unwrapping); both
# private keys exist on disk ONLY sealed under that custodian's own password
# (scrypt + AES-256-GCM). Shamir share i of every escrowed secret is sealed to
# custodian i's ML-KEM key. Releasing anything therefore needs two different
# custodians to type their passwords: no single file, account or process
# memory snapshot taken before approval yields a share.
#
# Bootstrap: on first boot the custodian keys are sealed under the development
# passwords of the matching demo accounts (rbac: password = username + "_pass").
# Each custodian replaces theirs with POST /api/account/password, which
# re-seals the custodian key under the new password.
CUSTODIANS = (("AUT1", "authority"), ("AUT2", "authority_head"), ("AUT3", "admin"))


def dev_password(user: str) -> str:
    """Bootstrap-only development password (matches rbac's demo accounts)."""
    return f"{user}_pass"


class CustodianLocked(PermissionError):
    """Wrong custodian password, or no custodian key for that account."""


def _pack_priv(sk: bytes, dk: bytes) -> bytes:
    import base64
    import json
    # custodian (AUTn) key material only: officer keys never pass through here
    return json.dumps({"sk": base64.b64encode(sk).decode(),
                       "dk": base64.b64encode(dk).decode()}, sort_keys=True).encode()


def _unpack_priv(blob: bytes):
    import base64
    import json
    d = json.loads(blob)  # custodian (AUTn) key material only
    return base64.b64decode(d["sk"]), base64.b64decode(d["dk"])


class EscrowRelease:
    """Secrets reconstructed from the shares of two DIFFERENT custodians.
    Lives only in process memory; it is never written to disk."""

    def __init__(self, secrets_map: dict, custodians: list, request_id: str = None,
                 case_id: str = None):
        self._s = secrets_map          # escrow key -> (ss, ss_extra | None)
        self.custodians = sorted(custodians)
        self.request_id = request_id
        self.case_id = case_id
        self.created = time.time()

    def get(self, recipient_id: str, doc_id: str = None):
        """(ss, ss_extra) for one escrow entry. KeyError if outside this release."""
        k = Authority._escrow_key(recipient_id, doc_id)
        if k in self._s:
            return self._s[k]
        if recipient_id in self._s:  # legacy bare-rid entry
            return self._s[recipient_id]
        raise KeyError(f"{k} is not covered by escrow release {self.request_id}")

    def __len__(self):
        return len(self._s)

    def describe(self) -> str:
        return f"2-of-3 custodians {'+'.join(self.custodians)} (request {self.request_id})"


class Authority:
    """Station authority: custodian public keys, the escrow (shares sealed per
    custodian), the recipient registry, and the station vault key that seals
    content DEKs at rest (an HSM in production).

    Escrow is keyed by "doc_id||rid" (per-document ss). Legacy installs keyed
    escrow by bare rid; both are read.
    """

    def __init__(self, custodian_passwords: dict = None):
        from .keys import seal_blob
        self.custodians = {}
        for aid, user in CUSTODIANS:
            pk, sk = ML_DSA_65.keygen()
            ek, dk = ML_KEM_768.keygen()
            pw = (custodian_passwords or {}).get(user) or dev_password(user)
            self.custodians[aid] = {"id": aid, "user": user, "pk": pk, "ek": ek,
                                    "sealed": seal_blob(_pack_priv(sk, dk), pw)}
        self._index()
        # station vault key: seals every content DEK at rest (.dek files)
        self.ek, self.dk = ML_KEM_768.keygen()
        self.escrow = {}          # "doc||rid" or legacy "rid" -> {"sealed": json, "policy": ...}
        self.registry = {}        # recipient_id -> {"pk", "ek", "status"}

    def _index(self):
        self.pks = {aid: c["pk"] for aid, c in self.custodians.items()}
        self.eks = {aid: c["ek"] for aid, c in self.custodians.items()}

    # -- custodians ------------------------------------------------------
    def custodian_for_user(self, user: str):
        return next((aid for aid, c in self.custodians.items() if c["user"] == user), None)

    def unseal_custodian(self, aid: str, password: str):
        """(sk, dk) of one custodian, for the duration of one operation."""
        from .keys import open_blob
        c = self.custodians.get(aid)
        if not c:
            raise CustodianLocked(f"no custodian {aid}")
        try:
            return _unpack_priv(open_blob(c["sealed"], password or ""))
        except Exception:
            raise CustodianLocked(f"password does not unlock custodian key {aid}")

    def reseal_custodian(self, aid: str, old_password: str, new_password: str) -> None:
        from .keys import seal_blob
        sk, dk = self.unseal_custodian(aid, old_password)
        self.custodians[aid]["sealed"] = seal_blob(_pack_priv(sk, dk), new_password)

    # -- escrow: shares sealed per custodian ------------------------------
    def _seal_share(self, aid: str, aad: bytes, data: bytes) -> dict:
        import base64
        ss_k, ct_k = ML_KEM_768.encaps(self.eks[aid])
        ct = aes_gcm_encrypt(hkdf(ss_k, b"escrow-share|" + aad, 32), data)
        return {"custodian": aid, "kem_ct": base64.b64encode(ct_k).decode(),
                "ct": base64.b64encode(ct).decode()}

    @staticmethod
    def _open_share(dk: bytes, aad: bytes, sealed: dict) -> bytes:
        import base64
        ss_k = ML_KEM_768.decaps(dk, base64.b64decode(sealed["kem_ct"]))
        return aes_gcm_decrypt(hkdf(ss_k, b"escrow-share|" + aad, 32),
                               base64.b64decode(sealed["ct"]))

    def escrow_ss(self, recipient_id: str, ss: bytes, ek: bytes, pk: bytes = None,
                  doc_id: str = None, ss_extra: bytes = None):
        """Shamir-split `ss` (and optionally `ss_extra`, the DEK-seal secret for
        the same doc) 2-of-3; share i is sealed to custodian i. pk=None entries
        (DEK seals) do not touch the recipient registry."""
        import json
        key = self._escrow_key(recipient_id, doc_id)
        order = [aid for aid, _ in CUSTODIANS]

        def seal_all(secret: bytes, label: bytes) -> list:
            out = []
            for i, share in enumerate(shamir_split(secret, 2, 3)):
                aad = key.encode() + b"|" + label + b"|" + bytes([i + 1])
                out.append({"x": i + 1, **self._seal_share(order[i], aad, share)})
            return out

        sealed = {
            "policy": "2-of-3",
            "format": "custodian-sealed-v1",
            "shares": seal_all(ss, b"ss"),
            "check": hkdf(ss, b"escrow-check", 16).hex(),
            "sealed_at": time.time(),
            "doc_id": doc_id,
            "rid": recipient_id,
        }
        if ss_extra is not None:
            sealed["extra"] = seal_all(ss_extra, b"extra")
            sealed["extra_check"] = hkdf(ss_extra, b"escrow-check", 16).hex()
        self.escrow[key] = {"sealed": json.dumps(sealed), "policy": "2-of-3"}
        if doc_id:  # legacy bare-rid pointer for single-doc installs
            self.escrow[recipient_id] = self.escrow[key]
        if pk is not None:
            self.registry[recipient_id] = {"pk": pk, "ek": ek, "status": "ACTIVE"}

    def open_shares(self, aid: str, dk: bytes, keys: list = None) -> dict:
        """With ONE custodian's unsealed ML-KEM key, open that custodian's share
        of every escrow entry in scope: {key: {"x", "share", "extra"}}. One
        share alone reveals nothing (fresh Shamir polynomial per nibble)."""
        import json
        out = {}
        for key, rec in self.escrow.items():
            if keys is not None and key not in keys:
                continue
            sealed = json.loads(rec["sealed"])
            if sealed.get("format") != "custodian-sealed-v1":
                continue
            mine = next((s for s in sealed["shares"] if s["custodian"] == aid), None)
            if mine is None:
                continue
            # shares are bound to the record's canonical key; a legacy bare-rid
            # pointer reuses the same record
            canon = self._escrow_key(sealed["rid"], sealed.get("doc_id")).encode()
            entry = {"x": mine["x"], "extra": None,
                     "share": self._open_share(dk, canon + b"|ss|" + bytes([mine["x"]]), mine)}
            ex = next((s for s in sealed.get("extra", []) if s["custodian"] == aid), None)
            if ex is not None:
                entry["extra"] = self._open_share(dk, canon + b"|extra|" + bytes([ex["x"]]), ex)
            out[key] = entry
        return out

    def combine(self, deposits: dict, request_id: str = None, case_id: str = None) -> EscrowRelease:
        """Reconstruct from the shares of two DIFFERENT custodians."""
        import json
        if len(deposits) < 2:
            raise CustodianLocked("two different custodians must approve")
        (a1, d1), (a2, d2) = list(deposits.items())[:2]
        secrets_map = {}
        for key in set(d1) & set(d2):
            s1, s2 = d1[key], d2[key]
            ss = shamir_combine([(s1["x"], s1["share"]), (s2["x"], s2["share"])])
            sealed = json.loads(self.escrow[key]["sealed"])
            if hkdf(ss, b"escrow-check", 16).hex() != sealed["check"]:
                raise ValueError(f"escrow corruption at {key}")
            extra = None
            if s1["extra"] is not None and s2["extra"] is not None:
                extra = shamir_combine([(s1["x"], s1["extra"]), (s2["x"], s2["extra"])])
            secrets_map[key] = (ss, extra)
        return EscrowRelease(secrets_map, [a1, a2], request_id, case_id)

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

    @staticmethod
    def _escrow_key(recipient_id: str, doc_id: str = None) -> str:
        return f"{doc_id}||{recipient_id}" if doc_id else recipient_id

    # -- KEM ---------------------------------------------------------------
    def encaps_for(self, recipient_id: str, doc_id: str = None):
        """Station-side encapsulation; ss is escrowed 2-of-3, ct goes to the recipient."""
        ek = self.registry[recipient_id]["ek"]
        ss, ct = ML_KEM_768.encaps(ek)  # kyber-py returns (shared_secret, ct)
        self.escrow_ss(recipient_id, ss, ek, self.registry[recipient_id]["pk"], doc_id)
        return ss, ct

    # -- persistence: one file per custodian (sealed), vault, meta --------
    def save_split(self, auth_dir: str) -> None:
        """AUT1/2/3.json: public keys + the SEALED private keys of one custodian.
        vault.json: the station vault key (sealed when TRACESEAL_VAULT_PASSPHRASE
        is set). meta.json: escrow (custodian-sealed shares) + registry."""
        import base64
        import json as _json
        import os as _os
        from .keys import seal_blob
        _os.makedirs(auth_dir, exist_ok=True)
        b64 = lambda b: base64.b64encode(b).decode()

        def write(name, obj):
            p = _os.path.join(auth_dir, name)
            with open(p + ".tmp", "w") as f:
                _json.dump(obj, f)
            _os.replace(p + ".tmp", p)
            try:
                _os.chmod(p, 0o600)
            except Exception:
                pass

        for aid, c in self.custodians.items():
            write(f"{aid}.json", {"id": aid, "user": c["user"], "pk": b64(c["pk"]),
                                  "ek": b64(c["ek"]), "sealed": c["sealed"]})
        phrase = _os.environ.get("TRACESEAL_VAULT_PASSPHRASE")
        vault = {"ek": b64(self.ek)}
        if phrase:
            vault["sealed_dk"] = seal_blob(self.dk, phrase)
        else:
            vault["dk"] = b64(self.dk)
        write("vault.json", vault)
        write("meta.json", {"escrow": self.escrow,
                            "registry": {rid: {"pk": b64(v["pk"]), "ek": b64(v["ek"]),
                                               "status": v.get("status", "ACTIVE")}
                                         for rid, v in self.registry.items()}})

    @classmethod
    def load_split(cls, auth_dir: str):
        """Load the split layout; migrates the legacy layout (plaintext AUT
        signing keys + plaintext shares) in place. None when absent."""
        import base64
        import json as _json
        import os as _os
        from .keys import open_blob, seal_blob
        unb64 = lambda s: base64.b64decode(s)
        files = [_os.path.join(auth_dir, f"AUT{i}.json") for i in (1, 2, 3)]
        if not all(_os.path.exists(p) for p in files):
            return None
        obj = cls.__new__(cls)
        obj.custodians = {}
        legacy_vault = None
        try:
            for (aid, user), p in zip(CUSTODIANS, files):
                d = _json.load(open(p))
                if "sealed" in d:
                    obj.custodians[aid] = {"id": aid, "user": d.get("user", user),
                                           "pk": unb64(d["pk"]), "ek": unb64(d["ek"]),
                                           "sealed": d["sealed"]}
                else:  # legacy: plaintext signing key, shared vault key inside
                    ek, dk = ML_KEM_768.keygen()
                    obj.custodians[aid] = {
                        "id": aid, "user": user, "pk": unb64(d["pk"]), "ek": ek,
                        "sealed": seal_blob(_pack_priv(unb64(d["sk"]), dk), dev_password(user))}
                    if d.get("ek") and d.get("dk"):
                        legacy_vault = (unb64(d["ek"]), unb64(d["dk"]))
        except Exception:
            return None
        obj._index()
        vp = _os.path.join(auth_dir, "vault.json")
        if _os.path.exists(vp):
            v = _json.load(open(vp))
            obj.ek = unb64(v["ek"])
            if "sealed_dk" in v:
                phrase = _os.environ.get("TRACESEAL_VAULT_PASSPHRASE")
                if not phrase:
                    raise RuntimeError("vault key is sealed: set TRACESEAL_VAULT_PASSPHRASE")
                obj.dk = open_blob(v["sealed_dk"], phrase)
            else:
                obj.dk = unb64(v["dk"])
        elif legacy_vault:
            obj.ek, obj.dk = legacy_vault
        else:
            obj.ek, obj.dk = ML_KEM_768.keygen()
        try:
            m = _json.load(open(_os.path.join(auth_dir, "meta.json")))
        except Exception:
            m = {}
        obj.escrow = m.get("escrow", {})
        obj.registry = {rid: {"pk": unb64(v["pk"]), "ek": unb64(v["ek"]),
                              "status": v.get("status", "ACTIVE")}
                        for rid, v in m.get("registry", {}).items()}
        obj._migrate_plain_escrow()
        return obj

    @classmethod
    def from_legacy_dict(cls, d: dict):
        """Legacy single authority.json → custodian layout (migration only)."""
        import base64
        unb64 = lambda s: base64.b64decode(s)
        obj = cls()
        if d.get("ek") and d.get("dk"):
            obj.ek, obj.dk = unb64(d["ek"]), unb64(d["dk"])
        obj.escrow = d.get("escrow", {})
        obj.registry = {rid: {"pk": unb64(v["pk"]), "ek": unb64(v["ek"]),
                              "status": v.get("status", "ACTIVE")}
                        for rid, v in d.get("registry", {}).items()}
        obj._migrate_plain_escrow()
        return obj

    def _migrate_plain_escrow(self) -> int:
        """Legacy entries stored all three shares in plaintext side by side:
        reconstruct once and re-seal per custodian. Returns entries migrated."""
        import json
        n = 0
        for key, rec in list(self.escrow.items()):
            try:
                sealed = json.loads(rec["sealed"])
            except Exception:
                continue
            if sealed.get("format") == "custodian-sealed-v1":
                continue
            shares = sealed.get("shares") or []
            if len(shares) < 2 or "data" not in shares[0]:
                continue
            pairs = [(s["x"], bytes.fromhex(s["data"])) for s in shares]
            ss = shamir_combine(pairs[:2])
            extra = None
            if sealed.get("extra"):
                extra = shamir_combine([(i + 1, bytes.fromhex(h))
                                        for i, h in enumerate(sealed["extra"])][:2])
            rid, doc_id = sealed.get("rid") or key.split("||")[-1], sealed.get("doc_id")
            saved_registry = self.registry.get(rid)
            self.escrow_ss(rid, ss, None, None, doc_id, ss_extra=extra)
            if doc_id is None and "||" not in key:
                self.escrow[key] = self.escrow[self._escrow_key(rid, None)]
            if saved_registry is not None:
                self.registry[rid] = saved_registry
            n += 1
        return n
