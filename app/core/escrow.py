"""TraceSeal escrow approval board — escrow release REQUIRES 2-of-3 authority approval.

Flow:
  Investigator → ESCROW_REQUEST (case, reason, recipient, doc)
              → custodian ×2 approve, each with their OWN password, which
                unseals their custodian key: ML-DSA signature over the request
                + their Shamir share of every escrowed secret in scope
              → two different custodians → secrets reconstructed IN MEMORY
The tracer runs only against such a release (no release, no trace). Events
(REQUESTED / APPROVED / RELEASED) land on the forensic ledger AND the audit
log. Opened shares and released secrets are never written to disk.
"""
import base64
import json
import os
import secrets
import time

from dilithium_py.ml_dsa import ML_DSA_65

from . import audit
from .storelock import serialized

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REQ_FILE = os.path.join(ROOT, "storage", "escrow_requests.json")
RELEASE_TTL = 8 * 3600  # released secrets are forgotten after a working day


@serialized
class EscrowBoard:
    """State machine per request: PENDING → APPROVED (2-of-3) | DENIED → RELEASED."""

    def __init__(self, authority, ledger, path: str = None):
        self.authority = authority   # app.core.crypto.Authority (holds authority ML-DSA keys)
        self.ledger = ledger         # LedgerNetwork — escrow events go on the forensic ledger
        self.path = path or REQ_FILE
        self.requests = {}
        self._deposits = {}          # req_id -> {custodian_id: opened shares}  (memory only)
        self._releases = {}          # req_id -> EscrowRelease                   (memory only)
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

    def approve(self, req_id: str, authority_user: str, password: str) -> dict:
        """A custodian approves with THEIR OWN password. That password unseals
        their custodian key for this call only: it signs the request (ML-DSA)
        and opens their Shamir share of every escrowed secret in scope. The
        opened shares stay in memory; once two DIFFERENT custodians have
        deposited, the secrets are reconstructed into an in-memory release."""
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            raise KeyError(f"unknown escrow request {req_id}")
        if rec["status"] not in ("PENDING", "APPROVED", "RELEASED"):
            raise ValueError(f"request is {rec['status']} and cannot be approved")
        aid = self.authority.custodian_for_user(authority_user)
        if aid is None:
            raise ValueError(f"{authority_user} holds no custodian key")
        waiting = aid in self._deposits.get(req_id, {})
        live = self.release_for_request(req_id) is not None
        if (live or waiting) and any(a["id"] == aid for a in rec["approvals"]):
            raise ValueError(f"{aid} already approved")
        sk, dk = self.authority.unseal_custodian(aid, password)  # raises CustodianLocked
        sig = ML_DSA_65.sign(sk, self._binds(rec))
        shares = self.authority.open_shares(aid, dk)
        del sk, dk
        # an approval recorded before a restart has no shares in memory any
        # more: the same custodian approving again replaces it
        rec["approvals"] = [a for a in rec["approvals"] if a["id"] != aid]
        rec["approvals"].append({
            "id": aid, "user": authority_user,
            "sig": base64.b64encode(sig).decode(), "ts": time.time()})
        self._deposits.setdefault(req_id, {})[aid] = shares
        self.ledger.append("escrow_approval", {
            "request_id": req_id, "authority": aid, "user": authority_user,
            "case_id": rec["case_id"], "shares_opened": len(shares)})
        deposits = {a: d for a, d in self._deposits[req_id].items()
                    if any(x["id"] == a for x in rec["approvals"])}
        if len(deposits) >= 2 and self.verify_sigs_rec(rec):
            self._releases[req_id] = self.authority.combine(deposits, req_id, rec["case_id"])
            self._deposits.pop(req_id, None)  # shares are consumed into the release
            if rec["status"] == "PENDING":
                rec["status"] = "APPROVED"
            audit.record("ESCROW_APPROVED", authority_user,
                         request_id=req_id, approvals=len(rec["approvals"]))
        self._save()
        return self._public(rec)

    # ------------------------------------------------------------------ in-memory releases
    def release_for_request(self, req_id: str):
        r = self._releases.get(req_id)
        if r is None:
            return None
        if time.time() - r.created > RELEASE_TTL:
            self._releases.pop(req_id, None)
            return None
        return r

    def release_for_case(self, case_id: str):
        """The live release for a case: two custodians approved in this
        process lifetime, signatures still verify, not expired."""
        self._load()
        for req_id, rec in sorted(self.requests.items(), key=lambda kv: -kv[1].get("created", 0)):
            if rec["case_id"] != case_id or rec["status"] == "DENIED":
                continue
            r = self.release_for_request(req_id)
            if r is not None and self.verify_sigs(req_id):
                return r
        return None

    def any_active_release(self):
        """Newest live release of any case (the engineers' Lab)."""
        self._load()
        for req_id, rec in sorted(self.requests.items(), key=lambda kv: -kv[1].get("created", 0)):
            if rec["status"] == "DENIED":
                continue
            r = self.release_for_request(req_id)
            if r is not None and self.verify_sigs(req_id):
                return r
        return None

    def drop_case(self, case_id: str) -> int:
        """Forget released secrets when a case closes."""
        n = 0
        for req_id, rec in self.requests.items():
            if rec["case_id"] == case_id:
                n += self._releases.pop(req_id, None) is not None
                self._deposits.pop(req_id, None)
        return n

    def _public(self, rec: dict) -> dict:
        out = dict(rec)
        out["release_live"] = self.release_for_request(rec["request_id"]) is not None
        out["shares_waiting"] = sorted(self._deposits.get(rec["request_id"], {}))
        return out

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
        return self.verify_sigs(req_id) and self.release_for_request(req_id) is not None

    def verify_sigs(self, req_id: str) -> bool:
        """Re-verify the 2-of-3 ML-DSA approvals whatever the status is."""
        self._load()  # cross-process freshness: file is source of truth
        rec = self.requests.get(req_id)
        if not rec:
            return False
        return self.verify_sigs_rec(rec)

    def verify_sigs_rec(self, rec: dict) -> bool:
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

    def view(self, req_id: str = None) -> dict:
        self._load()  # cross-process freshness: file is source of truth
        if req_id:
            rec = self.requests.get(req_id)
            return self._public(rec) if rec else {}
        # newest first
        return {k: self._public(v) for k, v in
                sorted(self.requests.items(), key=lambda kv: -kv[1].get("created", 0))}

    def pending(self) -> list:
        self._load()  # cross-process freshness: file is source of truth
        return [r for r in self.requests.values() if r["status"] == "PENDING"]
