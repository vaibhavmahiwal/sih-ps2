"""TraceSeal escrow approval board — escrow release REQUIRES 2-of-3 authority approval.

Flow (replaces silent tracer-side release):
  Investigator → ESCROW_REQUEST (case, reason, recipient, doc)
              → AUTHORITY ×2 approve (ML-DSA-signed)
              → 2-of-3 reached → release authorized
All three events (REQUESTED / APPROVED / RELEASED) land on the forensic ledger
AND the security audit log. Shares are never exposed — only the derived secret.
"""
import base64
import json
import os
import secrets
import time

from dilithium_py.ml_dsa import ML_DSA_65

from . import audit

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REQ_FILE = os.path.join(ROOT, "storage", "escrow_requests.json")


class EscrowBoard:
    """State machine per request: PENDING → APPROVED (2-of-3) | DENIED → RELEASED."""

    def __init__(self, authority, ledger, path: str = None):
        self.authority = authority   # app.core.crypto.Authority (holds authority ML-DSA keys)
        self.ledger = ledger         # LedgerNetwork — escrow events go on the forensic ledger
        self.path = path or REQ_FILE
        self.requests = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.requests = json.load(f)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.requests, f)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ flow
    def request(self, case_id: str, rid: str, doc_id: str, requester: str,
                reason: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        req_id = "ESC-" + secrets.token_hex(3).upper()
        rec = {
            "request_id": req_id, "case_id": case_id, "rid": rid, "doc_id": doc_id,
            "requester": requester, "reason": reason, "status": "PENDING",
            "created": time.time(), "approvals": [], "denials": [],
            "released_at": None,
        }
        self.requests[req_id] = rec
        self._save()
        self.ledger.append("escrow_request", {
            "request_id": req_id, "case_id": case_id, "rid": rid,
            "doc_id": doc_id, "requester": requester,
            "reason": reason[:120]})
        audit.record("ESCROW_REQUEST", requester, request_id=req_id,
                     case_id=case_id, rid=rid, doc_id=doc_id)
        return rec

    def approve(self, req_id: str, authority_user: str) -> dict:
        """AUTHORITY signs the request binds; 2 valid approvals → APPROVED."""
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            raise KeyError(f"unknown escrow request {req_id}")
        if rec["status"] not in ("PENDING", "APPROVED"):
            raise ValueError(f"request is {rec['status']} — cannot approve")
        # the calling user must be an AUTHORITY-role account; we bind the
        # authority key AUT<idx> matching their registered slot (demo: key 0/1/2
        # by the digit in the username, else sequential).
        idx = self._slot_for(authority_user)
        aid, _, sk = self.authority.keys[idx]
        binds = self._binds(rec)
        sig = ML_DSA_65.sign(sk, binds)
        if any(a["id"] == aid for a in rec["approvals"]):
            raise ValueError(f"{aid} already approved")
        rec["approvals"].append({
            "id": aid, "user": authority_user,
            "sig": base64.b64encode(sig).decode(), "ts": time.time()})
        self.ledger.append("escrow_approval", {
            "request_id": req_id, "authority": aid, "user": authority_user,
            "case_id": rec["case_id"]})
        if len(rec["approvals"]) >= 2:
            rec["status"] = "APPROVED"
            audit.record("ESCROW_APPROVED", authority_user,
                         request_id=req_id, approvals=len(rec["approvals"]))
        self._save()
        return rec

    def deny(self, req_id: str, authority_user: str, why: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            raise KeyError(f"unknown escrow request {req_id}")
        rec["denials"].append({"user": authority_user, "why": why, "ts": time.time()})
        rec["status"] = "DENIED"
        audit.record("ESCROW_DENIED", authority_user, request_id=req_id, why=why[:120])
        self._save()
        return rec

    def release_authorized(self, req_id: str) -> bool:
        """True iff status == APPROVED (2 valid ML-DSA approvals re-verified)."""
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec or rec["status"] != "APPROVED":
            return False
        return self.verify_sigs(req_id)

    def verify_sigs(self, req_id: str) -> bool:
        """Re-verify the 2-of-3 ML-DSA approvals whatever the status is —
        lets an already-RELEASED request authorize a repeat trace without
        consuming a new approval round."""
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            return False
        signers = set()
        binds = self._binds(rec)
        for a in rec["approvals"]:
            pk = self.authority.pks.get(a["id"])
            if a["id"] not in signers and pk and \
                    ML_DSA_65.verify(pk, binds, base64.b64decode(a["sig"])):
                signers.add(a["id"])
        ok = len(signers)
        return ok >= 2

    def mark_released(self, req_id: str) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            raise KeyError(f"unknown escrow request {req_id}")
        rec["status"] = "RELEASED"
        rec["released_at"] = time.time()
        self._save()
        self.ledger.append("escrow_release", {
            "request_id": req_id, "case_id": rec["case_id"], "rid": rec["rid"],
            "doc_id": rec["doc_id"], "approvals": [a["id"] for a in rec["approvals"]]})
        audit.record("ESCROW_RELEASED", rec["requester"], request_id=req_id)
        return rec

    # ------------------------------------------------------------------ views
    def _binds(self, rec: dict) -> bytes:
        return json.dumps({"request_id": rec["request_id"], "case_id": rec["case_id"],
                           "rid": rec["rid"], "doc_id": rec["doc_id"],
                           "requester": rec["requester"]}, sort_keys=True).encode()

    def _slot_for(self, user: str) -> int:
        # Deterministic slot from the username (sha256, NOT hash() — the
        # builtin string hash is process-randomized, so the same user would
        # land on different authority keys after every restart).
        import hashlib as _h
        for ch in user:
            if ch.isdigit():
                return int(ch) % 3
        return int(_h.sha256(user.encode()).hexdigest(), 16) % 3

    def view(self, req_id: str = None) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        if req_id:
            return self.requests.get(req_id, {})
        # newest first
        return dict(sorted(self.requests.items(),
                           key=lambda kv: -kv[1].get("created", 0)))

    def pending(self) -> list:
        self._load()  # cross-process freshness: file is source of truth
        return [r for r in self.requests.values() if r["status"] == "PENDING"]
