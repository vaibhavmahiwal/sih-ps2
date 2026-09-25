"""TraceSeal service — orchestration of the full R1–R8 flow.

Decrypt path enforces the attestation-ACK render gate (review BUG 5): no
watermarked PDF leaves the client until the ledger ACKs the signed attestation.
Tracing re-derives PNs from ledger fields + 2-of-3 escrow release (review BUG 1
fix in product form): patterns are NEVER stored, every escrow access is audited
on the ledger.
"""
import base64
import hashlib
import json
import os
import secrets
import time

import fitz
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

from .crypto import (Authority, aes_gcm_decrypt, aes_gcm_encrypt, derive_pn,
                     hkdf, pn_commitment, pack_payload_v1, pack_station_binds, SHA256)
from .ledger import LedgerNetwork
from .watermark import ALPHA, OPS_ALPHA, OPS_MODE, Tracer, mark_pdf, render_page_gray

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


class TraceSealSystem:
    def __init__(self, root: str = None):
        self.root = root or ROOT
        self.storage = os.path.join(self.root, "storage")
        self.docs_dir = os.path.join(self.storage, "docs")
        self.users_dir = os.path.join(self.storage, "users")
        self.leaks_dir = os.path.join(self.storage, "leaks")
        for d in (self.docs_dir, self.users_dir, self.leaks_dir):
            os.makedirs(d, exist_ok=True)
        self.authority = Authority()
        self.ledger = LedgerNetwork(self.authority, os.path.join(self.storage, "ledger"))
        # ledger must verify checkpoints against the SAME authority object that
        # service persists — rebind after authority load (see _load_state).
        self.documents = {}   # doc_id -> meta (name, doc_hash, wrapped cts)
        self.sessions = {}    # (doc_id, rid) -> [{session_id, pn_commit, seq}]
        self._load_state()
        self.ledger.authority = self.authority

    # ------------------------------------------------------------ persistence
    def _authority_path(self):
        return os.path.join(self.storage, "authority.json")

    def _load_state(self):
        # authority keys + escrow + registry (0600). Fresh boot without this file
        # previously lost all escrow — restarts broke tracing. Now persisted.
        ap = self._authority_path()
        if os.path.exists(ap):
            try:
                with open(ap) as f:
                    self.authority = Authority.from_dict(json.load(f))
            except Exception:
                pass  # corrupt -> keep fresh authority, docs still load
        idx = os.path.join(self.docs_dir, "index.json")
        if os.path.exists(idx):
            with open(idx) as f:
                self.documents = json.load(f)
        sidx = os.path.join(self.docs_dir, "sessions.json")
        if os.path.exists(sidx):
            with open(sidx) as f:
                raw = json.load(f)
            self.sessions = {(k.split("||")[0], k.split("||")[1]): v for k, v in raw.items()}

    def _save_state(self):
        with open(os.path.join(self.docs_dir, "index.json"), "w") as f:
            json.dump(self.documents, f)
        raw = {f"{k[0]}||{k[1]}": v for k, v in self.sessions.items()}
        with open(os.path.join(self.docs_dir, "sessions.json"), "w") as f:
            json.dump(raw, f)
        # persist authority (keys + escrow + registry) — restart-safe tracing.
        ap = self._authority_path()
        with open(ap, "w") as f:
            json.dump(self.authority.to_dict(), f)
        try:
            os.chmod(ap, 0o600)
        except Exception:
            pass
        # keep ledger seq in sync with the max committed row (not a counter that
        # resets on reboot and reuses seq numbers).
        try:
            mx = 0
            for n in self.ledger.nodes:
                for r in n.rows:
                    if r.get("seq", 0) > mx:
                        mx = r["seq"]
            if mx > self.ledger.seq:
                self.ledger.seq = mx
        except Exception:
            pass

    # ------------------------------------------------------------ R3: enrollment
    def enroll(self, rid: str) -> dict:
        pk, sk = ML_DSA_65.keygen()
        ek, dk = ML_KEM_768.keygen()
        self.authority.registry[rid] = {"pk": pk, "ek": ek, "status": "ACTIVE"}
        with open(os.path.join(self.users_dir, f"{rid}.json"), "w") as f:
            json.dump({"sk": b64(sk), "dk": b64(dk), "pk": b64(pk), "ek": b64(ek)}, f)
        self.ledger.append("enroll", {"rid": rid, "pk_sha": hashlib.sha256(pk).hexdigest()[:16]})
        self._save_state()
        return {"rid": rid, "status": "enrolled (ML-DSA-65 + ML-KEM-768 keypairs generated)"}

    # ------------------------------------------------------------ R4/R7: publish + distribute
    def upload_document(self, name: str, pdf_bytes: bytes) -> dict:
        doc_id = "DOC-" + secrets.token_hex(3).upper()
        doc_hash = SHA256(pdf_bytes)
        dek = secrets.token_bytes(32)
        ct = aes_gcm_encrypt(dek, pdf_bytes)
        with open(os.path.join(self.docs_dir, f"{doc_id}.ct"), "wb") as f:
            f.write(ct)
        with open(os.path.join(self.docs_dir, f"{doc_id}.dek"), "wb") as f:
            f.write(dek)
        # clean 150-dpi reference renders — the tracer's trusted geometry source,
        # one per page (multi-page marking buys √n_pages detection gain)
        import numpy as np
        import PIL.Image as PILImage
        n_pages = len(fitz.open(stream=pdf_bytes, filetype="pdf"))
        for i in range(n_pages):
            ref = render_page_gray(pdf_bytes, i, 150)
            PILImage.fromarray(ref.astype("uint8")).save(
                os.path.join(self.docs_dir, f"{doc_id}.ref.{i}.png"))
        self.documents[doc_id] = {
            "name": name, "doc_hash": doc_hash.hex(), "pages": len(fitz.open(stream=pdf_bytes, filetype="pdf")),
            "wrapped": {},
        }
        self._save_state()
        self.ledger.append("publish", {"doc_id": doc_id, "name": name, "doc_hash": doc_hash.hex()})
        return {"doc_id": doc_id, "doc_hash": doc_hash.hex()[:16] + "…", "aes": "AES-256-GCM"}

    def distribute(self, doc_id: str, rid: str) -> dict:
        """Proper envelope encryption: content ct is shared; the random DEK is
        WRAPPED per recipient with a KEM-derived key (one-time-pad style wrap:
        wrap_i = HKDF(ss_i) XOR DEK — PQ-safe because ss_i is uniform)."""
        doc_hash = bytes.fromhex(self.documents[doc_id]["doc_hash"])
        with open(os.path.join(self.docs_dir, f"{doc_id}.dek"), "rb") as f:
            dek = f.read()
        ss, ct = self.authority.encaps_for(rid, doc_id)  # authority-side ss → 2-of-3 escrow
        wrap = bytes(a ^ b for a, b in zip(hkdf(ss, doc_hash + b"dek-wrap", 32), dek))
        self.documents[doc_id]["wrapped"][rid] = {
            "kem_ct": b64(ct),      # 1088-byte ML-KEM-768 ciphertext for this recipient
            "dek_wrap": wrap.hex(), # DEK wrapped (XOR) with HKDF(ss_i)
        }
        self._save_state()
        self.ledger.append("distribute", {"doc_id": doc_id, "rid": rid,
                                          "escrow": "2-of-3 sealed"})
        return {"doc_id": doc_id, "rid": rid, "ml_kem": "ML-KEM-768 encaps",
                "escrow": "ss sealed under 2-of-3 authority shares",
                "dek": "wrapped with HKDF(ss_i) (envelope)"}

    # ------------------------------------------------------------ R1/R2/R3: ACK-gated decrypt
    def decrypt_and_mark(self, doc_id: str, rid: str, dpi: int = 150,
                         alpha: float = None, mode: str = None) -> dict:
        """R1+R2+R3 in one atomic flow. THE RENDER GATE (BUG 5): the watermarked
        PDF is produced in-memory, but only released AFTER the ledger ACKs the
        signed attestation. No ACK → no leakable pixels. All pages are marked;
        alpha=None auto-selects by density (dense α=10 spec, sparse α=24 measured)."""
        mode = OPS_MODE if mode is None else mode
        """R1+R2+R3 in one atomic flow. THE RENDER GATE (BUG 5): the watermarked
        PDF is produced in-memory, but only released AFTER the ledger ACKs the
        signed attestation. No ACK → no leakable pixels."""
        with open(os.path.join(self.users_dir, f"{rid}.json")) as f:
            user = json.load(f)
        meta = self.documents[doc_id]
        doc_hash = bytes.fromhex(meta["doc_hash"])
        with open(os.path.join(self.docs_dir, f"{doc_id}.ct"), "rb") as f:
            ct_blob = f.read()

        ss = ML_KEM_768.decaps(unb64(user["dk"]), unb64(meta["wrapped"][rid]["kem_ct"]))
        wrap = bytes.fromhex(meta["wrapped"][rid]["dek_wrap"])
        dek = bytes(a ^ b for a, b in zip(hkdf(ss, doc_hash + b"dek-wrap", 32), wrap))
        plain = aes_gcm_decrypt(dek, ct_blob)

        session_id = secrets.token_bytes(16)
        pn = derive_pn(ss, doc_hash, session_id)
        commit = pn_commitment(pn, self.ledger.salt)
        marked, stats = mark_pdf(plain, pn, None, dpi, alpha, mode)

        payload = pack_payload_v1(doc_hash, session_id, commit, int(time.time()))
        att_sig = ML_DSA_65.sign(unb64(user["sk"]), payload)
        event = {"doc_id": doc_id, "rid": rid, "session_id": session_id.hex(),
                 "pn_commit": commit.hex(), "payload": b64(payload), "sig": b64(att_sig),
                 "client_ts": int(time.time())}
        res = self.ledger.append("attest", event)
        if not res["ack"]:
            raise RuntimeError("ledger did not ACK attestation — RENDER REFUSED")

        # payload v2: station co-signature over the TRUSTED time (review 2.2 fix)
        binds = pack_station_binds(doc_hash, session_id, commit,
                                   int(res["row"]["ts"] * 1000), res["seq"])
        receipt_sigs = []
        for aid, _, sk in self.authority.keys[:2]:
            receipt_sigs.append({"id": aid, "sig": b64(ML_DSA_65.sign(sk, binds))})
        self.ledger.append("station_receipt", {"doc_id": doc_id, "rid": rid,
                                               "session_id": session_id.hex(),
                                               "appended_at_ref": res["row"]["ts"],
                                               "seq": res["seq"], "sigs": receipt_sigs})

        self.sessions.setdefault((doc_id, rid), []).append(
            {"session_id": session_id.hex(), "pn_commit": commit.hex(), "seq": res["seq"]})
        self._save_state()
        out_name = f"{rid}_{doc_id}_{session_id.hex()[:8]}.pdf"
        with open(os.path.join(self.users_dir, out_name), "wb") as f:
            f.write(marked)
        return {
            "rid": rid, "doc_id": doc_id, "session_id": session_id.hex(),
            "pn_commit": commit.hex()[:16] + "…",
            "render_gate": f"RELEASED after ledger ACK (seq {res['seq']}, acked by nodes {res['acked_by']})",
            "watermark": stats, "saved_as": out_name,
        }

    # ------------------------------------------------------------ R6/R8: tracer
    def trace_leak(self, pdf_bytes: bytes, doc_id: str = None, case_id: str = None) -> dict:
        """Leak → render → fair re-sync → z vs candidates re-derived from
        ledger + 2-of-3 escrow → T=6σ verdict → full proof chain.

        Robustness: old installs may lack escrow for stale docs (pre-persistence
        bug overwrote per-rid ss). Those docs are SKIPPED, not crashed — a stale
        doc must never block attribution of the current leak.
        """
        case_id = case_id or "CASE-" + secrets.token_hex(3).upper()
        doc_ids = [doc_id] if doc_id else list(self.documents)
        best = None
        skipped_docs = []
        for did in doc_ids:
            meta = self.documents.get(did)
            if not meta:
                continue
            doc_hash = bytes.fromhex(meta["doc_hash"])
            candidates = {}
            for (d, rid), sess in self.sessions.items():
                if d != did:
                    continue
                try:
                    ss = self.authority.escrow_release(rid, "tracer", case_id, did)
                except (KeyError, AssertionError):
                    try:
                        ss = self.authority.escrow_release(rid, "tracer", case_id)
                    except (KeyError, AssertionError):
                        skipped_docs.append(f"{did}/{rid}:no-escrow")
                        continue
                self.ledger.append("escrow_audit", {"case": case_id, "rid": rid,
                                                    "released_by": "tracer", "policy": "2-of-3",
                                                    "doc_id": did})
                pns = []
                for s in sess:
                    try:
                        pn = derive_pn(ss, doc_hash, bytes.fromhex(s["session_id"]))
                    except Exception:
                        continue
                    if pn_commitment(pn, self.ledger.salt).hex() != s["pn_commit"]:
                        # stale ss (pre per-doc escrow) — skip this session, keep others.
                        skipped_docs.append(f"{did}/{rid}/{s['session_id'][:8]}:commit-mismatch")
                        continue
                    pns.append((s["session_id"], pn))
                if pns:
                    candidates[rid] = pns
            if not candidates:
                continue
            try:
                refs = [_load_ref(os.path.join(self.docs_dir, f"{did}.ref.{i}.png"))
                        for i in range(meta["pages"])]
            except Exception:
                skipped_docs.append(f"{did}:no-ref")
                continue
            leak_pages = [_load_leak(pdf_bytes, r.shape, i) for i, r in enumerate(refs)]
            result = Tracer(refs).trace(leak_pages, candidates)
            result["doc_id"] = did
            if best is None or (result.get("best") and best.get("best") and
                                result["best"]["z"] > best["best"]["z"]):
                best = result
        if best is None:
            return {"verdict": "UNATTRIBUTED", "why": "no enrolled sessions for this document",
                    "threshold": 6.0, "skipped": skipped_docs}

        proof = {}
        if best["verdict"] == "ATTRIBUTED":
            rid = best["best"]["recipient"]
            sid = None
            for s in self.sessions.get((best["doc_id"], rid), []):
                if s["session_id"].startswith(best["best"]["session"]):
                    sid = s
            rows = [r for r in self.ledger.nodes[0].rows if r["type"] == "attest" and
                    json.loads(r["payload"]).get("rid") == rid]
            sig_ok = False
            ev = None
            if sid:
                ev = next((json.loads(r["payload"]) for r in rows
                           if json.loads(r["payload"])["session_id"] == sid["session_id"]), None)
                if ev and rid in self.authority.registry:
                    pk = self.authority.registry[rid]["pk"]
                    try:
                        sig_ok = ML_DSA_65.verify(pk, unb64(ev["payload"]), unb64(ev["sig"]))
                    except Exception:
                        sig_ok = False
            chain = self.ledger.nodes[0].verify()
            # station receipt: 2-of-3 co-sign over trusted time (payload v2)
            receipt_ok, receipt_why = False, "no receipt"
            if sid:
                rrows = [json.loads(r["payload"]) for r in self.ledger.nodes[0].rows
                         if r["type"] == "station_receipt" and
                         json.loads(r["payload"]).get("session_id") == sid["session_id"]]
                if rrows:
                    rr = rrows[0]
                    try:
                        doc_h = bytes.fromhex(self.documents[best["doc_id"]]["doc_hash"])
                        binds = pack_station_binds(
                            doc_h, bytes.fromhex(sid["session_id"]),
                            bytes.fromhex(sid["pn_commit"]),
                            int(rr["appended_at_ref"] * 1000), rr["seq"])
                        ok = 0
                        for s in rr.get("sigs", []):
                            pk_a = self.authority.pks.get(s["id"])
                            if pk_a is not None and ML_DSA_65.verify(
                                    pk_a, binds, unb64(s["sig"])):
                                ok += 1
                        receipt_ok = ok >= 2
                        receipt_why = f"{ok}/2 station sigs valid"
                    except Exception as e:
                        receipt_why = f"receipt verify error: {e!r}"[:120]
            # checkpoint + merkle coverage for the attestation seq
            cp_ok, cp_why = False, "no checkpoint"
            try:
                cps = self.ledger.latest_checkpoint_covering(
                    sid["seq"] if sid else 0) if sid else None
                if cps:
                    cp_ok, cp_why = True, (
                        f"covered by checkpoint up_to={cps['up_to_seq']} "
                        f"root={cps['root'][:12]}… sigs={cps.get('sigs_ok','?')}")
                else:
                    cp_why = "attestation predates latest checkpoint (run /api checkpoint or tamper-lab checkpoint)"
            except Exception as e:
                cp_why = f"checkpoint check error: {e!r}"[:120]
            proof = {"attestation_signature": "VALID" if sig_ok else "INVALID",
                     "pn_commitment": "matches ledger" if sid else "session not found",
                     "chain": chain["why"],
                     "station_receipt": f"{'VALID' if receipt_ok else 'MISSING/INVALID'} — {receipt_why}",
                     "checkpoint": cp_why,
                     "escrow_releases": f"2-of-3, audited on ledger (case {case_id})",
                     "margin": f"top z={best['best']['z']} runner-up={best.get('runner_up_z')} "
                               f"null_max={best.get('null_max_abs_z')}"}
        self.ledger.append("trace", {"case": case_id, "verdict": best["verdict"],
                                     "best": best.get("best"), "doc_id": best.get("doc_id")})
        return {"case_id": case_id, **best, "proof_chain": proof}

    # ------------------------------------------------------------ attack lab
    def simulate_leak(self, src_path: str, attack: str) -> str:
        """Create a leaked artifact as a PDF container (jpeg30 / jpeg60 /
        screenshot / shift / clean). Keeping leaks as PDFs means the tracer
        re-renders them on the exact reference grid at 150 dpi — the realistic
        'recipient exported/forwarded the file' channel."""
        import io as _io
        import numpy as np
        import PIL.Image as PILImage
        import PIL.ImageFilter as PILImageFilter
        with open(src_path, "rb") as f:
            pdf_bytes = f.read()
        src = fitz.open(stream=pdf_bytes, filetype="pdf")
        name = os.path.splitext(os.path.basename(src_path))[0]

        def rebuild(arrs):
            outl = fitz.open()
            for a in arrs:
                buf = _io.BytesIO()
                PILImage.fromarray(a.astype("uint8")).save(buf, "PNG")
                pt_w, pt_h = a.shape[1] * 72.0 / 150, a.shape[0] * 72.0 / 150
                p = outl.new_page(width=pt_w, height=pt_h)
                p.insert_image(fitz.Rect(0, 0, pt_w, pt_h), stream=buf.getvalue(),
                               keep_proportion=False)
            return outl.tobytes()

        pages = [render_page_gray(pdf_bytes, i, 150) for i in range(len(src))]
        if attack.startswith("jpeg"):
            q = int(attack[4:])
            hit = []
            for a in pages:
                buf = _io.BytesIO()
                PILImage.fromarray(a.astype("uint8")).save(buf, "JPEG", quality=q)
                hit.append(np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64))
            data = rebuild(hit)
        elif attack == "screenshot":
            # Realistic screen-capture pipeline: display downscale + capture blur
            # (anti-aliasing/subpixel rendering) + back to full grid. Measured in
            # demo/sweep work: this lands z in the 2–5σ band → UNATTRIBUTED at T=6σ.
            hit = []
            for a in pages:
                img = PILImage.fromarray(a.astype("uint8"))
                small = img.resize((int(img.width * 0.5), int(img.height * 0.5)))
                small = small.filter(PILImageFilter.GaussianBlur(0.8))
                hit.append(np.asarray(small.resize(img.size).convert("L"), dtype=np.float64))
            data = rebuild(hit)
        elif attack == "shift":
            hit = [np.roll(np.roll(a, 5, axis=0), 7, axis=1) for a in pages]
            data = rebuild(hit)
        else:  # clean re-save
            data = pdf_bytes
        out = os.path.join(self.leaks_dir, f"{name}_{attack}.pdf")
        with open(out, "wb") as f:
            f.write(data)
        return out

    def status(self) -> dict:
        return {
            "ledger": self.ledger.status(),
            "verify": self.ledger.verify_all(),
            "documents": len(self.documents),
            "enrolled": sorted(self.authority.registry.keys()),
            "sessions": sum(len(v) for v in self.sessions.values()),
        }


def _load_leak(data: bytes, ref_shape, page_no: int = 0) -> "np.ndarray":
    """Load a leaked artifact (PDF or image) and normalize it to the reference
    frame. The tracer's geometry is fixed to the clean reference page, so the
    leak must land on exactly the same pixel grid before DCT extraction."""
    import io
    import numpy as np
    import PIL.Image as PILImage
    if data[:5] == b"%PDF-":
        arr = render_page_gray(data, page_no, 150)
    else:
        arr = np.asarray(PILImage.open(io.BytesIO(data)).convert("L"), dtype=np.float64)
    if arr.shape != tuple(ref_shape):
        arr = np.asarray(PILImage.fromarray(arr.astype("uint8")).resize(
            (int(ref_shape[1]), int(ref_shape[0]))), dtype=np.float64)
    return arr


def _load_ref(path: str):
    import numpy as np
    import PIL.Image as PILImage
    return np.asarray(PILImage.open(path).convert("L"), dtype=np.float64)


def _png_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()
