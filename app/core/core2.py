"""TraceSeal orchestration v2 — composes the new security/forensics layer onto
the proven TraceSealSystem without touching its verified core:

  RBAC (enforced in server) · key lifecycle registry · encrypted keystore ·
  document policy engine + expiry · escrow approval board ·
  forensic case manager (chain of custody, JSON+PDF reports) ·
  replay protection · explicit session lifecycle · watermark visualization ·
  multi-document correlation · perf stats.
"""
import base64
import hashlib
import json
import os
import secrets
import time

import fitz
import numpy as np
import PIL.Image as PILImage

from . import audit, officers as officers_mod, policy as policy_mod, rbac
from .attacklab import AttackLab, perf_benchmarks
from .cases import EVIDENCE_DIR, CaseManager
from .crypto import Authority, derive_pn, hkdf, pack_payload_v1, pn_commitment
from .escrow import EscrowBoard
from .keys import KeyRegistry, seal_blob, open_blob


def mint_officer_token(navy_id: str) -> dict:
    return rbac.mint(navy_id, "OFFICER")
from .ledger import LedgerNetwork
from .service import ROOT, TraceSealSystem, _load_ref
from .watermark import PageGeometry, Tracer, bits_to_signs, mark_pdf, render_page_gray

SESSION_LIFECYCLE = ("SESSION_CREATED", "KEY_DERIVED", "DOCUMENT_DECRYPTED",
                     "WATERMARK_GENERATED", "DOCUMENT_RENDERED", "ATTESTATION_SIGNED",
                     "LEDGER_COMMITTED", "SESSION_CLOSED")


class TraceSealCore:
    """Composition root: owns the proven system + every new subsystem."""

    def __init__(self, ledger_mode: str = "embedded", node_ports: list = None):
        self.sys = TraceSealSystem(root=None, ledger_mode=ledger_mode,
                                   node_ports=node_ports)
        self.keyreg = KeyRegistry()
        self.officers = officers_mod.OfficerStore(self.sys.ledger)
        self.policies = policy_mod.PolicyStore()
        self.cases = CaseManager(self.sys.ledger, self.sys.ledger.salt)
        self.escrow_board = EscrowBoard(self.sys.authority, self.sys.ledger)
        self.lab = AttackLab(self.sys)
        self.session_log = {}                # session lifecycle records (item 22)
        self._adopt_existing_recipients()

    # ------------------------------------------------------------- migration
    def _adopt_existing_recipients(self):
        """Adopt recipients enrolled before the lifecycle registry existed."""
        for rid, meta in self.sys.authority.registry.items():
            if not self.keyreg.is_active_recipient(rid):
                self.keyreg.adopt(rid, meta["pk"], meta["ek"])

    # ================================================================ items 3/4: identity
    def login(self, username: str, password: str) -> dict:
        return rbac.login(username, password)

    def whoami(self, token: str) -> dict:
        return rbac.identity(token)

    def users_view(self) -> dict:
        rbac.ensure_default_users()
        with open(rbac.USER_FILE) as f:
            raw = json.load(f)
        return {u: {"role": v["role"]} for u, v in raw.items()}

    # ================================================================ officer identity (§7-8, §11-13)
    def officer_login(self, navy_id: str, password: str) -> dict:
        """Officer login = Navy ID + protected credential (§47). The password
        unlocks the officer's SEALED private keys (keystore) — proving
        possession without the server ever storing the credential. Returns an
        OFFICER-role token bound to the navy_id; all officer routes resolve
        identity from the token, never from client-sent ids (§74-75)."""
        nid = (navy_id or "").strip().upper()
        gate = self.officers.may_act(nid)
        if not gate["ok"]:
            audit.record("LOGIN_FAILURE", nid, why=gate["code"])
            raise PermissionError(f"login refused: {gate['why']}")
        from .client import VAULT, has_keystore
        if not has_keystore(nid, self.sys.root):
            audit.record("LOGIN_FAILURE", nid, why="not enrolled")
            raise PermissionError("officer has no sealed keys — not enrolled")
        try:
            # the only way officer keys reach memory: their own password
            VAULT.unlock(nid, password, self.sys.root, ttl=rbac.ROLE_TOKEN_TTL)
        except Exception:
            audit.record("LOGIN_FAILURE", nid, why="bad credential")
            raise PermissionError("bad credentials")
        audit.record("LOGIN_SUCCESS", nid, role="OFFICER")
        audit.record("KEYSTORE_UNLOCKED", nid, action="officer login (in memory, token lifetime)")
        return mint_officer_token(nid)

    def officer_logout(self, navy_id: str) -> dict:
        from .client import VAULT
        VAULT.lock(navy_id, self.sys.root)
        audit.record("KEYSTORE_LOCKED", navy_id, action="officer sign-out")
        return {"locked": True}

    def change_password(self, username: str, role: str, old: str, new: str) -> dict:
        """Change an account password. For an officer this re-seals their
        keystore; for an escrow custodian it re-seals the custodian key, so the
        bootstrap development password stops working everywhere."""
        if len(new or "") < 10:
            raise ValueError("use at least 10 characters")
        resealed = []
        if role == "OFFICER":
            from .client import reseal_keystore
            try:
                reseal_keystore(username, old, new, self.sys.root)
            except PermissionError:
                raise PermissionError("current password is wrong")
            resealed.append("officer keystore")
        else:
            rbac.change_password(username, old, new)  # raises PermissionError
            aid = self.sys.authority.custodian_for_user(username)
            if aid:
                self.sys.authority.reseal_custodian(aid, old, new)
                self.sys._save_state()
                resealed.append(f"custodian key {aid}")
        audit.record("PASSWORD_CHANGED", username, resealed=resealed)
        return {"changed": True, "resealed": resealed}

    def create_officer(self, navy_id: str, name: str, rank: str,
                       authority_id: str = "FORENSIC_AUTHORITY") -> dict:
        """Authority-only: register the Navy identity (no keys yet)."""
        return self.officers.create(navy_id, name, rank, authority_id)

    def renew_officer(self, navy_id: str, authority_id: str = "FORENSIC_AUTHORITY") -> dict:
        return self.officers.renew(navy_id, authority_id)

    def revoke_officer(self, navy_id: str, authority_id: str, reason: str) -> dict:
        """Revoke the officer AND their active keys (defense in depth);
        history stays verifiable either way."""
        rec = self.officers.revoke(navy_id, authority_id, reason)
        try:
            if self.keyreg.is_active_recipient(navy_id):
                self.keyreg.revoke(navy_id, f"officer revoked: {reason}")
        except (KeyError, ValueError):
            pass
        if navy_id in self.sys.authority.registry:
            self.sys.authority.registry[navy_id]["status"] = "REVOKED"
            self.sys._save_state()
        return rec

    def list_officers(self) -> list:
        return self.officers.list()

    def _officer_gate(self, rid: str):
        """Enforce account status when an officer record exists (new flows).
        Legacy crypto-only rids without records stay permissive (run_demo)."""
        try:
            self.officers.view(rid)
        except KeyError:
            return None  # no record → legacy path, other gates still apply
        return self.officers.may_act(rid)

    # ================================================================ items 6/7: keys
    def enroll(self, rid: str, password: str = None) -> dict:
        """Enroll with lifecycle registry + password-sealed private keys.

        No password given → a random one-time password is generated, used for
        sealing, and RETURNED (store it — it is the only way to unseal). A
        predictable default would make the seal theater, so there isn't one.
        """
        # keys are generated, sealed under the password and dropped from
        # memory: the officer unlocks them by signing in
        res = self.sys.enroll(rid, password, keep_unlocked=False)
        one_time = res.pop("one_time_password", None)
        pk = self.sys.authority.registry[rid]["pk"]
        ek = self.sys.authority.registry[rid]["ek"]
        try:
            self.keyreg.enroll(rid, pk, ek)
        except ValueError:
            self.keyreg.rotate(rid, pk, ek, reason="re-enroll")
        # bind the public keys to the officer record (adopt a minimal record
        # for crypto-enrolled rids so gates + dashboards work uniformly)
        try:
            self.officers.view(rid)
        except KeyError:
            self.officers.create(rid, rid, "—",
                                 authority_id="crypto-enroll")
        self.officers.bind_keys(rid, pk, ek,
                                (self.keyreg.active(rid) or {}).get("key_id", f"{rid}-K1"))
        out = {**res, "keystore": "private keys sealed (scrypt + AES-256-GCM)",
               "key_id": (self.keyreg.active(rid) or {}).get("key_id")}
        if one_time:
            out["one_time_password"] = one_time
            out["keystore_note"] = ("no password supplied — sealed under a random "
                                    "one-time password shown once; store it to unseal later")
        return out

    def keys_view(self) -> dict:
        return self.keyreg.view()

    def rotate_key(self, rid: str, reason: str = "scheduled rotation",
                   password: str = None) -> dict:
        """ML-DSA/ML-KEM rotation: new ACTIVE keypair; old stays verifiable."""
        from dilithium_py.ml_dsa import ML_DSA_65 as _DSA
        from kyber_py.ml_kem import ML_KEM_768 as _KEM
        pk, sk = _DSA.keygen()
        ek, dk = _KEM.keygen()
        rec = self.keyreg.rotate(rid, pk, ek, reason)
        # update authority registry to the new key
        self.sys.authority.registry[rid] = {"pk": pk, "ek": ek, "status": "ACTIVE"}
        with open(os.path.join(self.sys.users_dir, f"{rid}.json"), "w") as f:
            json.dump({"pk": base64.b64encode(pk).decode(),
                       "ek": base64.b64encode(ek).decode()}, f)
        from .client import provision_sealed_keys
        one_time = None if password else secrets.token_urlsafe(16)
        provision_sealed_keys(rid, sk, dk, pk, ek, password or one_time, self.sys.root)
        del sk, dk
        self.sys._save_state()
        audit.record("KEY_ROTATED", rid, key_id=rec["key_id"], reason=reason)
        if one_time:
            rec = dict(rec, one_time_password=one_time)
        return rec

    def revoke(self, rid: str, reason: str) -> dict:
        rec = self.keyreg.revoke(rid, reason)
        if rid in self.sys.authority.registry:
            self.sys.authority.registry[rid]["status"] = "REVOKED"
            self.sys._save_state()
        return rec

    def archive_keys(self, rid: str) -> dict:
        return self.keyreg.archive(rid)

    # ================================================================ items 13/14: policy
    def publish(self, name: str, pdf_bytes: bytes, policy: dict = None,
                sender: str = None) -> dict:
        res = self.sys.upload_document(name, pdf_bytes, sender=sender)
        doc_id = res["doc_id"]
        recipients = []
        p = self.policies.set(doc_id, policy or
                              policy_mod.default_policy(recipients))
        self.sys.ledger.append("policy_set", {"doc_id": doc_id,
                                              "classification": p["classification"],
                                              "valid_until": p["valid_until"],
                                              "max_sessions": p["max_sessions"]})
        return {**res, "policy": p}

    def send_document(self, sender: str, name: str, pdf_bytes: bytes,
                      recipients: list, policy: dict = None) -> dict:
        """Officer SEND (§14-15): one ciphertext, KEM-wrap per recipient,
        distribution record + ledger rows. Sender must be an ACTIVE officer."""
        gate = self.officers.may_act(sender)
        if not gate["ok"]:
            self.sys.ledger.append("decrypt_denied", {
                "rid": sender, "action": "send", "code": gate["code"],
                "why": gate["why"][:100]})
            raise PermissionError(f"send refused: {gate['why']}")
        res = self.publish(name, pdf_bytes, policy, sender=sender)
        doc_id = res["doc_id"]
        sent_to = []
        for rid in recipients:
            r = (rid or "").strip().upper()
            if not r or r == sender:
                continue
            self.distribute(doc_id, r)
            sent_to.append(r)
        return {**res, "sender": sender, "sent_to": sent_to}

    def inbox(self, rid: str) -> dict:
        """SENT vs RECEIVED views (§17, §51). Received entries carry sender +
        status only — never the full recipient list (§52 privacy)."""
        sent, received = [], []
        for doc_id, meta in self.sys.documents.items():
            if meta.get("sender") == rid:
                sent.append({"doc_id": doc_id, "name": meta["name"],
                             "recipients": len(meta.get("wrapped", {})),
                             "status": "Distributed"})
            if rid in meta.get("wrapped", {}):
                dist = meta.get("distributions", {}).get(rid, {})
                sessions = len(self.sys.sessions.get((doc_id, rid), []))
                received.append({
                    "doc_id": doc_id, "name": meta["name"],
                    "from": meta.get("sender") or "authority",
                    "received_at": dist.get("at"),
                    "status": "READY TO DECRYPT" if sessions == 0
                              else f"{sessions} session(s)",
                    "sessions": sessions})
        return {"officer": rid, "sent": sent, "received": received}

    def set_policy(self, doc_id: str, policy: dict) -> dict:
        p = self.policies.set(doc_id, policy)
        self.sys.ledger.append("policy_set", {"doc_id": doc_id,
                                              "classification": p["classification"]})
        return p

    def distribute(self, doc_id: str, rid: str) -> dict:
        """Envelope distribute + policy allow-list update (review fix).

        publish() creates a policy with an EMPTY recipient list (recipients are
        unknown at publish time). Without this step every later decrypt would
        be denied NOT_ALLOWED — distributing is what authorizes the recipient.
        """
        denied = self._deny_if_inactive(rid, "distribute")
        if denied:
            raise PermissionError(denied["why"])
        r = self.sys.distribute(doc_id, rid)
        p = self.policies.get(doc_id)
        if p is None:
            p = self.policies.ensure_default(doc_id, [rid])
        if rid not in p["allowed_recipients"]:
            p = self.policies.set(doc_id, {**p, "allowed_recipients":
                                            [*p["allowed_recipients"], rid]})
            self.sys.ledger.append("policy_set", {
                "doc_id": doc_id, "classification": p["classification"],
                "authorized": rid})
        r["policy"] = {"allowed_recipients": p["allowed_recipients"],
                       "classification": p["classification"]}
        return r

    def _deny_if_inactive(self, rid: str, action: str):
        """Account-status gate (§11): expired/revoked officers cannot act.
        Returns None when clear, else the denial dict."""
        gate = self._officer_gate(rid)
        if gate is not None and not gate["ok"]:
            self.sys.ledger.append("decrypt_denied", {
                "rid": rid, "action": action, "code": gate["code"],
                "why": gate["why"][:100]})
            audit.record("DECRYPT_DENIED_POLICY", rid, code=gate["code"])
            return {"denied": True, "code": gate["code"], "why": gate["why"]}
        return None

    def decrypt(self, doc_id: str, rid: str, dpi: int = 150, password: str = None) -> dict:
        """Policy-gated decrypt: officer status, expiry / recipient list /
        max sessions, key registry."""
        meta = self.sys.documents.get(doc_id)
        if not meta:
            raise KeyError(f"unknown document {doc_id}")
        denied = self._deny_if_inactive(rid, "decrypt")
        if denied:
            return denied
        if not self.keyreg.is_active_recipient(rid):
            self.sys.ledger.append("decrypt_denied", {
                "doc_id": doc_id, "rid": rid, "code": "REVOKED",
                "why": f"{rid} has no ACTIVE key (revoked or never enrolled)"})
            audit.record("DECRYPT_DENIED_POLICY", rid, doc_id=doc_id, code="REVOKED")
            return {"denied": True, "code": "REVOKED",
                    "why": f"{rid} has no ACTIVE key (revoked or never enrolled)"}
        sessions_used = len(self.sys.sessions.get((doc_id, rid), []))
        gate = self.policies.check_decrypt(doc_id, rid, sessions_used)
        if not gate["ok"]:
            self.sys.ledger.append("decrypt_denied", {
                "doc_id": doc_id, "rid": rid, "code": gate["code"],
                "why": gate["why"][:100]})
            return {"denied": True, "code": gate["code"], "why": gate["why"]}
        d = self.sys.decrypt_and_mark(doc_id, rid, dpi=dpi, password=password)
        # explicit session lifecycle record (item 22)
        sid = d["session_id"]
        self.session_log[sid] = {
            "doc_id": doc_id, "rid": rid, "state": "SESSION_CLOSED",
            "lifecycle": [
                {"step": "SESSION_CREATED", "ts": d.get("ts_created", time.time())},
                {"step": "KEY_DERIVED"},
                {"step": "DOCUMENT_DECRYPTED"},
                {"step": "WATERMARK_GENERATED"},
                {"step": "DOCUMENT_RENDERED"},
                {"step": "ATTESTATION_SIGNED"},
                {"step": "LEDGER_COMMITTED", "detail": d["render_gate"]},
                {"step": "SESSION_CLOSED"},
            ],
            "meta": {"psnr_db": d["watermark"]["psnr_db"],
                     "cells": d["watermark"]["cells"],
                     "alpha": d["watermark"]["alpha"],
                     "pages": d["watermark"]["pages_marked"]},
        }
        audit.record("DOCUMENT_DECRYPT", rid, doc_id=doc_id, session=sid[:8])
        # remaining sessions under policy
        p = self.policies.get(doc_id)
        if p and p["max_sessions"]:
            used = len(self.sys.sessions.get((doc_id, rid), []))
            d["sessions_remaining"] = max(0, p["max_sessions"] - used)
        return d

    def recipient_dashboard(self, rid: str) -> dict:
        """Item 15 — the recipient's view: documents, status, sessions left."""
        rows = []
        for doc_id, meta in self.sys.documents.items():
            p = self.policies.view(doc_id)
            allowed = (not p) or rid in p.get("allowed_recipients", [])
            sessions = len(self.sys.sessions.get((doc_id, rid), []))
            if not allowed:
                continue
            expired = bool(p.get("expired"))
            status = ("EXPIRED" if expired else
                      "REVOKED" if not self.keyreg.is_active_recipient(rid) else "AVAILABLE")
            row = {"doc_id": doc_id, "name": meta["name"], "status": status,
                   "sessions_used": sessions,
                   "classification": p.get("classification", "—") if p else "—",
                   "valid_until": p.get("valid_until_human", "—") if p else "—"}
            if p and p.get("max_sessions"):
                row["sessions_remaining"] = max(0, p["max_sessions"] - sessions)
            rows.append(row)
        return {"recipient": rid, "documents": rows}

    # ================================================================ items 1/2/12: cases
    def case_create(self, investigator: str, reason: str, doc_id: str = None) -> dict:
        c = self.cases.create(investigator, reason, doc_id)
        c["state"] = "INVESTIGATING"
        self.cases.set_state(c["case_id"], "INVESTIGATING", "case opened and assigned")
        return self.cases.get(c["case_id"])

    def evidence_upload(self, case_id: str, uploader: str, filename: str,
                        data: bytes) -> dict:
        ev = self.cases.add_evidence(case_id, uploader, filename, data)
        return ev

    def case_trace(self, case_id: str, evidence_id: str, investigator: str,
                   doc_id: str = None) -> dict:
        """Open the gated trace: files an escrow-board request so the 2-of-3
        approval can proceed while custody is recorded. Tracing itself stays
        blocked until the board approves (see case_trace_run)."""
        c = self.cases.get(case_id)
        if not c:
            raise KeyError(f"unknown case {case_id}")
        ev = next((e for e in c["evidence"] if e["evidence_id"] == evidence_id), None)
        if not ev:
            raise KeyError(f"evidence {evidence_id} not in case")
        with open(os.path.join(EVIDENCE_DIR, ev["storage"]), "rb") as f:
            data = f.read()
        self.cases.custody_action(case_id, evidence_id, "TRACED", investigator)
        self.cases.set_state(case_id, "ESCROW_PENDING",
                             f"trace of {evidence_id} requires 2-of-3 escrow approval")
        board_req = self.escrow_board.request(
            case_id, "*", doc_id or c.get("doc_id") or "*",
            investigator, f"trace {evidence_id} in {case_id}")
        audit.record("TRACE_STARTED", investigator, case_id=case_id,
                     evidence_id=evidence_id)
        return {"case": self.cases.get(case_id), "data_len": len(data),
                "escrow_request": board_req["request_id"],
                "next": "2 AUTHORITY approvals on the escrow request, then case_trace_run"}

    def case_trace_run(self, case_id: str, evidence_id: str, investigator: str,
                       doc_id: str = None) -> dict:
        """Run the tracer — REFUSES unless the escrow board approved this case
        (2-of-3 ML-DSA approvals re-verified). The gate is real, not a label."""
        c = self.cases.get(case_id)
        if not c:
            raise KeyError(f"unknown case {case_id}")
        release = self.escrow_board.release_for_case(case_id)
        if release is None:
            approved = any(r["case_id"] == case_id and r["status"] in ("APPROVED", "RELEASED")
                           for r in self.escrow_board.view().values())
            raise PermissionError(
                f"case {case_id}: escrow was approved earlier, but released secrets live only "
                "in memory and this station has restarted or the release expired. Two "
                "custodians must approve again." if approved else
                f"case {case_id} has no escrow release: file a request and have two "
                "different custodians approve it with their own passwords")
        req_id = release.request_id
        first_run = self.escrow_board.view(req_id).get("status") == "APPROVED"
        ev = next((e for e in c["evidence"] if e["evidence_id"] == evidence_id), None)
        if not ev:
            raise KeyError(f"evidence {evidence_id} not in case")
        path = os.path.join(EVIDENCE_DIR, ev["storage"])
        with open(path, "rb") as f:
            t = self.sys.trace_leak(f.read(), doc_id, case_id=case_id, release=release)
        if first_run:
            self.escrow_board.mark_released(req_id)  # consume once; repeats re-verify sigs
        t["evidence_id"] = evidence_id
        t["evidence_file"] = ev["original_filename"]
        proof = dict(t.get("proof_chain", {}))
        proof["station"] = self._station_record(t)
        self.cases.attach_trace(case_id, t, proof,
                                self._identity_record(t))
        self.cases.custody_action(case_id, evidence_id, "WATERMARK_EXTRACTED", investigator,
                                  f"z={(t.get('best') or {}).get('z')}")
        self.cases.custody_action(case_id, evidence_id, "REPORTED", investigator)
        return t

    def _identity_record(self, t: dict):
        """§38 identity block: navy profile + key fingerprint for the winner."""
        best = t.get("best") or {}
        rid = best.get("recipient")
        if not rid:
            return None
        try:
            prof = self.officers.view(rid)
            ident = {"navy_id": prof["navy_id"], "name": prof["name"],
                     "rank": prof.get("rank_or_designation"),
                     "key_id": prof.get("key_id"),
                     "status": prof.get("computed_status")}
        except KeyError:
            ident = {"navy_id": rid}
        try:
            ident["ml_dsa_pk_fp"] = self.sys.authority.registry[rid]["pk"][:16].hex() + "…"
        except (KeyError, TypeError):
            pass
        return ident

    def _station_record(self, t: dict):
        """Authoritative ledger time for the attributed session (§25): seq +
        station-appended_at pulled from the station_receipt row."""
        best = t.get("best") or {}
        doc_id, sess = t.get("doc_id"), (best.get("session") or "")
        if not doc_id or not sess:
            return None
        for r in self.sys.ledger.primary.rows:
            if r["type"] != "station_receipt":
                continue
            try:
                p = json.loads(r["payload"])
            except Exception:
                continue
            if p.get("session_id", "").startswith(sess):
                return {"seq": p.get("seq"),
                        "appended_at": p.get("appended_at_ref"),
                        "sigs": len(p.get("sigs", []))}
        return None

    def case_report_json(self, case_id: str) -> str:
        return self.cases.export_json(case_id)

    def case_report_pdf(self, case_id: str) -> str:
        return self.cases.export_pdf(case_id)

    def case_close(self, case_id: str, by: str, disputed: bool = False) -> dict:
        self.escrow_board.drop_case(case_id)  # forget released secrets
        return self.cases.close(case_id, by, disputed)

    def lab_release(self):
        """The engineers' Lab traces only under a live two-custodian release."""
        r = self.escrow_board.any_active_release()
        if r is None:
            raise PermissionError("no live escrow release: open a case and have two "
                                  "different custodians approve it first")
        return r

    # ================================================================ item 23: correlation
    def correlation(self) -> dict:
        """Multi-leak correlation: who leaks repeatedly across documents?"""
        per = {}
        for (doc_id, rid), sess in self.sys.sessions.items():
            per.setdefault(rid, {"documents": set(), "sessions": 0})
            per[rid]["documents"].add(doc_id)
            per[rid]["sessions"] += len(sess)
        traces = [json.loads(r["payload"]) for r in self.sys.ledger.primary.rows
                  if r["type"] == "trace"]
        flags = {}
        for t in traces:
            if t.get("verdict") == "ATTRIBUTED" and t.get("best"):
                rid = t["best"].get("recipient")
                flags.setdefault(rid, []).append(
                    {"case": t.get("case"), "doc": t.get("doc_id"),
                     "z": t["best"].get("z")})
        out = {}
        for rid, v in per.items():
            out[rid] = {"documents": sorted(v["documents"]), "sessions": v["sessions"],
                        "attributed_leaks": flags.get(rid, []),
                        "leak_count": len(flags.get(rid, []))}
        return out

    # ================================================================ item 11: visualization
    def visualize(self, leak_name: str, doc_id: str = None, release=None) -> dict:
        """Why the tracer believes a watermark exists: original page, extracted
        correlation heat, and the per-block score map for the best candidate."""
        leaks_dir = self.sys.leaks_dir
        path = os.path.join(leaks_dir, os.path.basename(leak_name))
        with open(path, "rb") as f:
            data = f.read()
        did = doc_id or next(iter(self.sys.documents), None)
        meta = self.sys.documents.get(did)
        if not meta:
            raise KeyError("no documents enrolled")
        refs = [_load_ref(os.path.join(self.sys.docs_dir, f"{did}.ref.{i}.png"))
                for i in range(meta["pages"])]
        from .service import leak_pages_full
        leak_pages = leak_pages_full(data, refs)
        tracer = Tracer(refs)
        # per-page diffs at shift (0,0) for the best candidate
        candidates = {}
        for (d, rid), sess in self.sys.sessions.items():
            if d != did:
                continue
            try:
                ss, _ = (release or self.lab_release()).get(rid, did)
            except KeyError:
                continue
            pns = []
            for s in sess:
                pn = derive_pn(ss, bytes.fromhex(meta["doc_hash"]),
                               bytes.fromhex(s["session_id"]))
                if pn_commitment(pn, self.sys.ledger.salt).hex() == s["pn_commit"]:
                    pns.append((s["session_id"], pn))
            if pns:
                candidates[rid] = pns
        # build score images: correlation of each 8x8-block diff with each PN
        out_pages = []
        for pidx, (geo, leak) in enumerate(zip(tracer.geos, leak_pages)):
            heat = np.zeros(geo.mask.shape, dtype=np.float64)
            best_scores = {}
            for rid, sessions in candidates.items():
                for sid_hex, pn in sessions:
                    # the tracer's own statistic and per-block evidence map
                    z = tracer.score(leak_pages, pn)
                    if rid not in best_scores or z > best_scores[rid][0]:
                        best_scores[rid] = (z, tracer.heatmap(leak, pn, pidx))
            # heatmap of the best candidate
            if best_scores:
                rid_best = max(best_scores, key=lambda k: best_scores[k][0])
                heat = best_scores[rid_best][1]
            else:
                heat = np.zeros(geo.mask.shape)
            # normalize to 0..255
            hmax = np.abs(heat).max() or 1.0
            img = (np.abs(heat) / hmax * 255).astype(np.uint8)
            out_pages.append(PILImage.fromarray(img).tobytes())
        # side-by-side PNG: reference | leak | heat
        viz_dir = os.path.join(self.sys.root, "storage", "viz")
        os.makedirs(viz_dir, exist_ok=True)
        files = []
        for i, heat_bytes in enumerate(out_pages):
            heat_img = PILImage.frombytes("L", (refs[i].shape[1] // 8, refs[i].shape[0] // 8),
                                          heat_bytes)
            heat_img = heat_img.resize((refs[i].shape[1], refs[i].shape[0]))
            combo = PILImage.new("L", (refs[i].shape[1], refs[i].shape[0] * 3 + 20), 255)
            combo.paste(PILImage.fromarray(refs[i].astype("uint8")), (0, 0))
            combo.paste(PILImage.fromarray(leak_pages[i].astype("uint8")),
                        (0, refs[i].shape[0] + 10))
            combo.paste(heat_img, (0, 2 * refs[i].shape[0] + 20))
            f = os.path.join(viz_dir, f"viz_{os.path.splitext(os.path.basename(leak_name))[0]}_p{i}.png")
            combo.save(f)
            files.append(os.path.basename(f))
        return {"images": files,
                "legend": "top: original reference · middle: leaked page · bottom: per-block watermark correlation heat (brighter = stronger match)"}

    # ================================================================ items 17-19
    def ledger_health(self) -> dict:
        return self.sys.ledger.health()

    def node_state(self, node: int, online: bool) -> dict:
        r = self.sys.ledger.set_node_state(node, online)
        audit.record("NODE_STATE", "authority", node=node, online=online)
        return r

    def recovery_test(self) -> dict:
        return self.sys.ledger.automated_recovery_test()

    def checkpoint_export(self) -> dict:
        r = self.sys.ledger.export_checkpoint()
        audit.record("CHECKPOINT_EXPORTED", "authority", sequence=r["sequence"])
        return r

    # ================================================================ item 21: replay
    def check_replay(self, event_payload_b64: str, sig_b64: str) -> dict:
        """Duplicate-attestation detection, backed by the service's FILE-BACKED
        seen set (survives restarts) — same state the decrypt intake enforces,
        so the API check and the gate can never disagree (§21)."""
        import hashlib as _hl
        event_id = _hl.sha256(
            (event_payload_b64 + sig_b64).encode()).hexdigest()
        if event_id in self.sys._replay_seen_ids():
            self.sys.ledger.append("replay_detected", {"event_id": event_id[:16] + "…"})
            audit.record("ADMIN_ACTION", "system", action="REPLAY_DETECTED",
                         event_id=event_id[:16])
            return {"ok": False, "why": "REPLAY DETECTED — event already accepted"}
        self.sys._replay_mark(event_id)
        return {"ok": True, "why": "first sighting — accepted"}

    # ================================================================ item 24: batch
    def batch_trace(self, leak_names: list, doc_id: str = None) -> dict:
        paths = [os.path.join(self.sys.leaks_dir, os.path.basename(n)) for n in leak_names]
        return self.lab.batch_trace(paths, doc_id, self.lab_release())

    # ================================================================ item 25: perf
    def perf(self) -> dict:
        base = perf_benchmarks()
        # trace timing from the most recent trace row if present
        traces = [r for r in self.sys.ledger.primary.rows if r["type"] == "trace"]
        base["documents"] = len(self.sys.documents)
        base["pages_processed"] = sum(m.get("pages", 0) for m in self.sys.documents.values())
        base["traces_run"] = len(traces)
        return base

    # ================================================================ item 27
    def audit_tail(self, limit: int = 100) -> list:
        return audit.tail(limit)

    def audit_verify(self) -> dict:
        return audit.verify()

    # ================================================================ item 28: terminology
    def storage_note(self) -> dict:
        return {
            "ledger": "3-node replicated append-only ledger using independent node stores (JSON per node)",
            "guarantees": ["SHA3-256 hash chain", "Merkle root checkpoints",
                           "2-of-3 quorum append", "2-of-3 authority-signed checkpoints",
                           "cross-node divergence detection", "quorum heal"],
            "note": "Storage engine is intentionally simple; the guarantees live in the protocol, not the database name.",
        }
