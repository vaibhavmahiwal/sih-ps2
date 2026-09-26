"""TraceSeal Navy officer identity store (§7-8, §11-13, §53 of PROMPT_SIH).

One record per officer — the persistent Navy identity that cryptographic
events bind to:

    navy_id, name, rank_or_designation, role, status,
    created_at, expires_at (default 365 days),
    ml_dsa_public_key, ml_kem_public_key, key_id

Status: ACTIVE | EXPIRED (time-derived) | REVOKED (explicit).
Expiry/revocation NEVER deletes history: old ledger events stay verifiable
(tested in tests/test_officers.py: expire → old trace still verifies).

Lifecycle transitions (authority-only at the API layer) append canonical
ledger events: OFFICER_CREATED / OFFICER_RENEWED / OFFICER_REVOKED.
Corrections are new events — rows are never updated in place (§56).
"""
import base64
import json
import os
import time

from . import audit
from .storelock import serialized

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICERS_FILE = os.path.join(ROOT, "storage", "officers.json")

DEFAULT_LIFETIME_DAYS = 365
STATUSES = ("ACTIVE", "REVOKED")


@serialized
class OfficerStore:
    """Persistent officer registry with time-derived expiry."""

    def __init__(self, ledger=None, path: str = None):
        self.ledger = ledger  # LedgerNetwork — lifecycle events go on-chain
        self.path = path or OFFICERS_FILE
        self.officers = {}
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.officers = json.load(f)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.officers, f)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------ lifecycle
    def create(self, navy_id: str, name: str, rank: str,
               authority_id: str = "FORENSIC_AUTHORITY",
               lifetime_days: int = DEFAULT_LIFETIME_DAYS) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        """Create an officer (Forensic Authority only — enforced server-side).
        365-day default validity (§8)."""
        nid = navy_id.strip().upper()
        if not nid or not name.strip():
            raise ValueError("navy_id and name are required")
        if nid in self.officers:
            raise ValueError(f"officer {nid} already exists")
        now = time.time()
        rec = {
            "navy_id": nid,
            "name": name.strip(),
            "rank_or_designation": rank.strip(),
            "role": "OFFICER",
            "status": "ACTIVE",
            "created_at": now,
            "expires_at": now + lifetime_days * 86400,
            "lifetime_days": lifetime_days,
            "ml_dsa_public_key": None,
            "ml_kem_public_key": None,
            "key_id": None,
        }
        self.officers[nid] = rec
        self._save()
        self._anchor("OFFICER_CREATED", {
            "officer_id": nid, "name": rec["name"],
            "authority_id": authority_id,
            "expires_at": rec["expires_at"]})
        audit.record("OFFICER_CREATED", authority_id, officer_id=nid)
        return self.view(nid)

    def bind_keys(self, navy_id: str, pk: bytes, ek: bytes, key_id: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        """Attach the officer's PUBLIC keys after cryptographic enrollment.
        Private keys NEVER enter this store (§9)."""
        rec = self._get(navy_id)
        rec["ml_dsa_public_key"] = base64.b64encode(pk).decode()
        rec["ml_kem_public_key"] = base64.b64encode(ek).decode()
        rec["key_id"] = key_id
        self._save()
        return self.view(navy_id)

    def renew(self, navy_id: str, authority_id: str = "FORENSIC_AUTHORITY",
              lifetime_days: int = DEFAULT_LIFETIME_DAYS) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        """Extend validity. Appends OFFICER_RENEWED with previous + new expiry;
        old ledger rows are untouched (§12)."""
        rec = self._get(navy_id)
        if rec["status"] == "REVOKED":
            raise ValueError(f"{navy_id} is REVOKED — renew is not allowed")
        previous = rec["expires_at"]
        rec["expires_at"] = time.time() + lifetime_days * 86400
        rec["lifetime_days"] = lifetime_days
        if rec["status"] != "ACTIVE":
            rec["status"] = "ACTIVE"
        self._save()
        self._anchor("OFFICER_RENEWED", {
            "officer_id": rec["navy_id"], "previous_expiry": previous,
            "new_expiry": rec["expires_at"], "authority_id": authority_id,
            "timestamp": time.time()})
        audit.record("OFFICER_RENEWED", authority_id, officer_id=rec["navy_id"])
        return self.view(navy_id)

    def revoke(self, navy_id: str, authority_id: str,
               reason: str = "authority decision") -> dict:
        self._load()  # cross-process freshness: file is source of truth
        """REVOKED blocks future protected activity; history stays (§13)."""
        rec = self._get(navy_id)
        rec["status"] = "REVOKED"
        rec["revoked_at"] = time.time()
        rec["revoke_reason"] = reason
        self._save()
        self._anchor("OFFICER_REVOKED", {
            "officer_id": rec["navy_id"], "authority_id": authority_id,
            "reason": reason[:120], "timestamp": time.time()})
        audit.record("OFFICER_REVOKED", authority_id, officer_id=rec["navy_id"])
        return self.view(navy_id)

    # ------------------------------------------------------------ reads
    def _get(self, navy_id: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        rec = self.officers.get(navy_id.strip().upper())
        if not rec:
            raise KeyError(f"unknown officer {navy_id}")
        return rec

    def status_of(self, navy_id: str) -> str:
        """ACTIVE | EXPIRED (time-derived) | REVOKED. Unknown → KeyError."""
        rec = self._get(navy_id)
        if rec["status"] == "REVOKED":
            return "REVOKED"
        if time.time() > rec["expires_at"]:
            return "EXPIRED"
        return "ACTIVE"

    def may_act(self, navy_id: str) -> dict:
        """Gate for protected operations (send / receive / decrypt / attest).
        Returns {'ok': True} or {'ok': False, 'code': ..., 'why': ...}."""
        try:
            st = self.status_of(navy_id)
        except KeyError:
            return {"ok": False, "code": "UNKNOWN_OFFICER",
                    "why": f"{navy_id} is not a registered officer"}
        if st != "ACTIVE":
            return {"ok": False, "code": st,
                    "why": f"officer {navy_id} is {st} — protected operations denied"}
        return {"ok": True, "why": "officer ACTIVE"}

    def view(self, navy_id: str) -> dict:
        """Public profile: never private keys (there are none here by design)."""
        import hashlib as _hl
        rec = self._get(navy_id)
        v = dict(rec)
        v["computed_status"] = self.status_of(navy_id)
        v["expires_human"] = time.strftime("%d %b %Y",
                                           time.localtime(rec["expires_at"]))
        try:
            v["ml_dsa_pk_fp"] = _hl.sha256(
                base64.b64decode(rec["ml_dsa_public_key"])).hexdigest()[:16] + "…"
        except Exception:
            v["ml_dsa_pk_fp"] = None
        return v

    def list(self) -> list:
        self._load()  # cross-process freshness: file is source of truth
        return sorted((self.view(n) for n in self.officers),
                      key=lambda r: r["navy_id"])

    # ------------------------------------------------------------ helpers
    def _anchor(self, event_type: str, payload: dict) -> None:
        if self.ledger is not None:
            try:
                self.ledger.append(event_type, payload)
            except Exception:
                pass  # anchor best-effort; audit row below always lands
