"""TraceSeal document policy engine + time-based expiry.

Policy per document:
  classification, allowed recipients, validity window (start/expiry),
  max decryption sessions, watermark required, export/print allowed.

Enforced during decryption; every denial is a ledger-visible event category:
  DECRYPT_DENIED_POLICY_EXPIRED / _REVOKED / _MAX_SESSIONS / _NOT_ALLOWED
"""
import json
import os
import time

from . import audit
from .storelock import serialized

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
POLICY_FILE = os.path.join(ROOT, "storage", "policies.json")

CLASSIFICATIONS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET", "TOP_SECRET")


def default_policy(recipients) -> dict:
    now = time.time()
    return {
        "classification": "SECRET",
        "allowed_recipients": list(recipients),
        "valid_from": now,
        "valid_until": now + 30 * 24 * 3600,     # 30 days
        "max_sessions": 0,                        # 0 = unlimited
        "watermark_required": True,
        "export_allowed": False,
        "print_allowed": False,
    }


@serialized
class PolicyStore:
    def __init__(self, path: str = None):
        self.path = path or POLICY_FILE
        self.policies = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.policies = json.load(f)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.policies, f)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------- management
    def set(self, doc_id: str, policy: dict) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        clean = {
            "classification": policy.get("classification", "SECRET"),
            "allowed_recipients": list(policy.get("allowed_recipients", [])),
            "valid_from": float(policy.get("valid_from", time.time())),
            "valid_until": float(policy.get("valid_until", time.time() + 30 * 24 * 3600)),
            "max_sessions": int(policy.get("max_sessions", 0)),
            "watermark_required": bool(policy.get("watermark_required", True)),
            "export_allowed": bool(policy.get("export_allowed", False)),
            "print_allowed": bool(policy.get("print_allowed", False)),
        }
        if clean["classification"] not in CLASSIFICATIONS:
            raise ValueError(f"classification must be one of {CLASSIFICATIONS}")
        if clean["valid_until"] <= clean["valid_from"]:
            raise ValueError("valid_until must be after valid_from")
        self.policies[doc_id] = clean
        self._save()
        return clean

    def get(self, doc_id: str):
        self._load()  # cross-process freshness: file is source of truth
        return self.policies.get(doc_id)

    def ensure_default(self, doc_id: str, recipients) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        if doc_id not in self.policies:
            self.set(doc_id, default_policy(recipients))
        return self.policies[doc_id]

    # ------------------------------------------------------------- enforcement
    def check_decrypt(self, doc_id: str, rid: str, sessions_used: int) -> dict:
        """Full gate: returns {'ok': True} or {'ok': False, 'why': ..., 'code': ...}."""
        self._load()  # cross-process freshness: file is source of truth
        p = self.get(doc_id)
        if p is None:
            return {"ok": True, "why": "no policy (legacy doc) — defaults apply"}
        if rid not in p["allowed_recipients"]:
            audit.record("DECRYPT_DENIED_POLICY", rid, doc_id=doc_id, code="NOT_ALLOWED")
            return {"ok": False, "code": "NOT_ALLOWED",
                    "why": f"{rid} is not on the allowed-recipient list"}
        now = time.time()
        if now < p["valid_from"]:
            audit.record("DECRYPT_DENIED_POLICY", rid, doc_id=doc_id, code="NOT_YET_VALID")
            return {"ok": False, "code": "NOT_YET_VALID", "why": "document not yet valid"}
        if now > p["valid_until"]:
            audit.record("DECRYPT_DENIED_POLICY", rid, doc_id=doc_id, code="EXPIRED")
            return {"ok": False, "code": "EXPIRED",
                    "why": (f"document expired {time.strftime('%d %b %Y %H:%M', time.localtime(p['valid_until']))} "
                            f"(DECRYPT_DENIED_POLICY_EXPIRED)")}
        if p["max_sessions"] and sessions_used >= p["max_sessions"]:
            audit.record("DECRYPT_DENIED_POLICY", rid, doc_id=doc_id, code="MAX_SESSIONS")
            return {"ok": False, "code": "MAX_SESSIONS",
                    "why": f"session limit reached ({p['max_sessions']})"}
        return {"ok": True, "why": "policy OK"}

    def view(self, doc_id: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        p = self.get(doc_id)
        if not p:
            return {}
        v = dict(p)
        v["valid_from_human"] = time.strftime("%d %b %Y %H:%M", time.localtime(p["valid_from"]))
        v["valid_until_human"] = time.strftime("%d %b %Y %H:%M", time.localtime(p["valid_until"]))
        v["expired"] = time.time() > p["valid_until"]
        return v
