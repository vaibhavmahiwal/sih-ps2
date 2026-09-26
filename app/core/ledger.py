"""TraceSeal ledger — SHA3-256 prev-hash chain + Merkle checkpoints, replicated
across 3 local nodes with quorum append (the "DLT gap" build item). A single
admin tampering with one node is overruled by the other two.
"""
import hashlib
import json
import os
import threading
import time

from .crypto import SHA3, SHA256


def _merkle_root(hashes):
    layer = list(hashes)
    if not layer:
        return b""
    while len(layer) > 1:
        layer = [SHA3(layer[i] + layer[i + 1]) if i + 1 < len(layer) else layer[i]
                 for i in range(0, len(layer), 2)]
    return layer[0]


class LedgerNode:
    """One replica. Persists rows to JSON; verifies its own chain on every read."""

    def __init__(self, node_id: int, dirpath: str):
        self.node_id = node_id
        self.path = os.path.join(dirpath, f"node{node_id}.json")
        self.rows = []
        self.checkpoints = []
        self.online = True
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                d = json.load(f)
            self.rows = d.get("rows", [])
            self.checkpoints = d.get("checkpoints", [])

    def _persist(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w") as f:
            json.dump({"rows": self.rows, "checkpoints": self.checkpoints}, f)

    # -- chain -------------------------------------------------------------
    @staticmethod
    def row_hash(seq: int, ts: float, prev_h: str, payload_hash: str, rtype: str) -> str:
        b = seq.to_bytes(8, "little") + struct_time_pack(ts) + \
            bytes.fromhex(prev_h) + bytes.fromhex(payload_hash) + rtype.encode()
        return SHA3(b).hex()

    def last_hash(self) -> str:
        return self.rows[-1]["h"] if self.rows else "00" * 32

    def replicate(self, row: dict) -> bool:
        """Accept a row only if it continues OUR local chain (prev matches).
        The row is deep-copied: each replica must hold INDEPENDENT state, or a
        local tamper would silently 'propagate' to every node via aliases."""
        if not self.online:
            return False
        row = json.loads(json.dumps(row))  # independent copy per replica
        if row["prev_h"] != self.last_hash():
            return False
        expect = self.row_hash(row["seq"], row["ts"], row["prev_h"], row["payload_hash"], row["type"])
        if expect != row["h"]:
            return False
        self.rows.append(row)
        self._persist()
        return True

    def verify(self) -> dict:
        prev = "00" * 32
        for i, r in enumerate(self.rows):
            if r["prev_h"] != prev:
                return {"ok": False, "why": f"chain broken at row {i} (prev-hash mismatch)"}
            if SHA256(r["payload"].encode()).hex() != r["payload_hash"]:
                return {"ok": False, "why": f"chain broken at row {i} (payload hash mismatch)"}
            h = self.row_hash(r["seq"], r["ts"], r["prev_h"], r["payload_hash"], r["type"])
            if h != r["h"]:
                return {"ok": False, "why": f"chain broken at row {i} (hash mismatch)"}
            prev = r["h"]
        for cp in self.checkpoints:
            sub = [r["h"] for r in self.rows[:cp["up_to_seq"]]]
            if _merkle_root([bytes.fromhex(h) for h in sub]).hex() != cp["root"]:
                return {"ok": False, "why": f"merkle mismatch at checkpoint covering {cp['up_to_seq']} rows"}
        return {"ok": True, "why": f"chain + {len(self.checkpoints)} checkpoints OK ({len(self.rows)} rows)"}

    def merkle_root(self, up_to: int) -> str:
        return _merkle_root([bytes.fromhex(r["h"]) for r in self.rows[:up_to]]).hex()

    # -- tamper simulation (attack lab) -------------------------------------
    def tamper_delete(self, i: int):
        del self.rows[i]
        self._persist()

    def tamper_edit(self, i: int):
        self.rows[i]["payload"] = json.loads(self.rows[i]["payload"])
        self.rows[i]["payload"]["tampered"] = True
        self.rows[i]["payload"] = json.dumps(self.rows[i]["payload"])
        self._persist()

    def tamper_reorder(self, i: int):
        self.rows[i], self.rows[i + 1] = self.rows[i + 1], self.rows[i]
        self._persist()

    def tamper_truncate_tail(self):
        self.rows = self.rows[:-1]
        self._persist()


def struct_time_pack(ts: float) -> bytes:
    import struct
    return struct.pack("<d", ts)


class LedgerNetwork:
    """3 replicated nodes + quorum append + station time + checkpoints."""

    QUORUM = 2

    def __init__(self, authority, dirpath: str):
        self.authority = authority
        self.dirpath = dirpath  # checkpoints/exports live beside the node stores
        self.nodes = [LedgerNode(i, dirpath) for i in range(3)]
        self.lock = threading.Lock()
        mx = 0
        for n in self.nodes:
            for r in n.rows:
                if r.get("seq", 0) > mx:
                    mx = r["seq"]
        self.seq = mx
        self.salt = b"traceseal-pn-salt-v1"

    def append(self, rtype: str, payload: dict, ts=None) -> dict:
        """Station-coordinated quorum append. Returns {ack, seq, row, acked_by}."""
        with self.lock:
            # monotonic seq: never reuse a seq that already exists on any node
            # (restart/heal previously reset a pure counter and duplicated seqs).
            mx = self.seq
            for n in self.nodes:
                for r in n.rows:
                    if r.get("seq", 0) > mx:
                        mx = r["seq"]
            self.seq = mx + 1
            seq = self.seq
            ts = ts if ts is not None else time.time()
            payload_bytes = json.dumps(payload, sort_keys=True).encode()
            payload_hash = SHA256(payload_bytes).hex()
            acks = []
            for attempt in range(2):  # retry once with fresh prev from a synced node
                synced = max(self.nodes, key=lambda n: (n.online, len(n.rows)))
                prev_h = synced.last_hash()
                row = {"seq": seq, "ts": ts, "prev_h": prev_h, "payload_hash": payload_hash,
                       "type": rtype, "payload": payload_bytes.decode()}
                row["h"] = LedgerNode.row_hash(seq, ts, prev_h, payload_hash, rtype)
                acks = [n.node_id for n in self.nodes if n.replicate(row)]
                if len(acks) >= self.QUORUM:
                    return {"ack": True, "seq": seq, "row": row, "acked_by": acks}
            return {"ack": False, "seq": seq, "row": row, "acked_by": acks}

    def checkpoint(self) -> dict:
        up_to = min(len(n.rows) for n in self.nodes if n.online) or len(self.nodes[0].rows)
        # up_to is a ROW COUNT; coverage check uses row counts, not seq numbers
        # (seq is monotonic but may skip after restarts — never equate the two).
        root = self.nodes[0].merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        for n in self.nodes:
            if n.online:
                n.checkpoints.append({"up_to_seq": up_to, "root": root,
                                      "sigs": cp["sigs"]})
                n._persist()
        return cp

    def auto_checkpoint(self) -> dict:
        """Seal a fresh 2-of-3 checkpoint over the current chain (the tracer
        calls this when the newest attestation predates checkpoint coverage, so
        a live trace always demonstrates signed Merkle coverage). No-op if empty."""
        online = [n for n in self.nodes if n.online]
        if not online:
            return {"ok": False, "why": "all nodes offline"}
        up_to = min(len(n.rows) for n in online)
        if up_to == 0:
            return {"ok": False, "why": "no rows to cover"}
        root = self.nodes[0].merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        for n in online:
            n.checkpoints.append({"up_to_seq": up_to, "root": root, "sigs": cp["sigs"]})
            n._persist()
        return {"ok": True, "why": f"checkpoint sealed: up_to={up_to} rows, "
                                   f"root={root[:12]}…, sigs 2-of-3"}

    def latest_checkpoint_covering(self, seq: int):
        """Return the newest checkpoint whose row-count covers `seq`.
        Seq here is the attestation row's seq; coverage is approximated by
        row count since seq is monotonic-increasing with rows."""
        best = None
        for cp in self.nodes[0].checkpoints:
            # checkpoint stores row-count in up_to_seq (legacy name) + sigs
            if cp.get("up_to_seq", 0) >= 1:
                ok = self.authority.verify_checkpoint_with(
                    {"root": cp["root"], "up_to_seq": cp["up_to_seq"],
                     "sigs": cp.get("sigs", [])})
                c = dict(cp)
                c["sigs_ok"] = ok
                if ok >= 2 and (best is None or c["up_to_seq"] > best["up_to_seq"]):
                    best = c
        if best is None:
            return None
        # does it cover this attestation? attestation with seq S lives at row
        # index ~ (position in chain); use row-count heuristic: covered if the
        # checkpoint was taken after the row exists.
        n_rows = len(self.nodes[0].rows)
        # find row index of seq
        idx = next((i for i, r in enumerate(self.nodes[0].rows)
                    if r.get("seq") == seq), None)
        if idx is not None and best["up_to_seq"] > idx:
            return best
        return None

    def verify_all(self) -> dict:
        out = {}
        for n in self.nodes:
            out[f"node{n.node_id}"] = n.verify() if n.online else {"ok": None, "why": "OFFLINE"}
            # checkpoint signature enforcement (2-of-3) — previously unchecked.
            if n.online:
                for cp in n.checkpoints:
                    sigs = cp.get("sigs")
                    if not sigs:
                        out[f"node{n.node_id}"] = {
                            "ok": False,
                            "why": f"checkpoint up_to={cp.get('up_to_seq')} has no authority sigs"} \
                            if out[f"node{n.node_id}"].get("ok") else out[f"node{n.node_id}"]
                        break
                    ok = self.authority.verify_checkpoint_with(
                        {"root": cp["root"], "up_to_seq": cp["up_to_seq"], "sigs": sigs})
                    if ok < 2:
                        out[f"node{n.node_id}"] = {
                            "ok": False,
                            "why": f"checkpoint up_to={cp.get('up_to_seq')} sigs {ok}/2 → REJECTED"}
                        break
        # cross-node equality
        h0 = [r["h"] for r in self.nodes[0].rows]
        for n in self.nodes[1:]:
            if n.online and [r["h"] for r in n.rows] != h0:
                out["divergence"] = {"ok": False, "why": f"node{n.node_id} diverges from node0"}
        return out

    # -- attack lab ---------------------------------------------------------
    # (row indexes are clamped: the UI sends row=-1 meaning "a recent row",
    # and an empty ledger reports honestly instead of IndexError)
    def attack_delete_row(self, node: int, i: int) -> dict:
        if not self.nodes[node].rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 1))
        self.nodes[node].tamper_delete(i)
        return self._detection(node)

    def attack_edit_row(self, node: int, i: int) -> dict:
        if not self.nodes[node].rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 1))
        self.nodes[node].tamper_edit(i)
        return self._detection(node)

    def attack_reorder(self, node: int, i: int) -> dict:
        if len(self.nodes[node].rows) < 2:
            return {"ok": False, "why": "need ≥2 rows to reorder — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 2))
        self.nodes[node].tamper_reorder(i)
        return self._detection(node)

    def attack_truncate_tail(self, node: int) -> dict:
        if not self.nodes[node].rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        self.nodes[node].tamper_truncate_tail()
        return self._detection(node)

    def attack_forged_checkpoint(self) -> dict:
        up_to = max(1, len(self.nodes[0].rows))
        root = self.nodes[0].merkle_root(up_to)
        forged = self.authority.forge_checkpoint_single_key(bytes.fromhex(root), up_to)
        ok = self.authority.verify_checkpoint_with(forged)
        return {"ok": ok < 2, "why": f"forged checkpoint → {ok} of 2 signatures valid → "
                                      f"{'REJECTED' if ok < 2 else 'ACCEPTED (?!)'}"}

    def _detection(self, node: int) -> dict:
        res = self.nodes[node].verify()
        cross = self.verify_all()
        detected = not res["ok"] or "divergence" in cross
        why = res["why"] if not res["ok"] else cross.get("divergence", {}).get(
            "why", f"node{node} diverges from quorum (cross-node comparison)")
        return {"ok": detected, "why": f"tamper on node{node} → {why}"}

    def heal(self, node: int) -> dict:
        """Quorum recovery: rebuild a tampered node from a replica whose chain
        verifies. Demonstrates why distribution beats a single ledger file."""
        donor = next((n for n in self.nodes
                      if n.online and n.node_id != node and n.verify()["ok"]), None)
        if donor is None:
            return {"ok": False, "why": "no clean donor node — quorum lost"}
        victim = self.nodes[node]
        victim.rows = json.loads(json.dumps(donor.rows))
        victim.checkpoints = json.loads(json.dumps(donor.checkpoints))
        victim._persist()
        res = victim.verify()
        return {"ok": res["ok"], "why": f"node{node} rebuilt from node{donor.node_id}: {res['why']}"}

    def status(self) -> dict:
        return {f"node{n.node_id}": {"rows": len(n.rows), "online": n.online,
                                     "checkpoints": len(n.checkpoints)} for n in self.nodes}

    def rows_view(self, limit=200):
        return list(reversed(self.nodes[0].rows[-limit:]))

    # ------------------------------------------------------------- node lifecycle (item 17/18)
    def set_node_state(self, node: int, online: bool) -> dict:
        """Simulate a node going OFFLINE / rejoining. Quorum math reacts live:
        3 online → 3/3 · 1 offline → 2/3 QUORUM AVAILABLE · 2 offline → WRITE BLOCKED."""
        self.nodes[node].online = bool(online)
        online_n = sum(1 for n in self.nodes if n.online)
        quorum = "QUORUM AVAILABLE" if online_n >= self.QUORUM else "WRITE BLOCKED"
        return {"ok": True, "why": f"node{node} {'ONLINE' if online else 'OFFLINE'} → "
                                    f"{online_n}/3 · {quorum}",
                "online": online_n, "quorum": online_n >= self.QUORUM}

    def health(self) -> dict:
        """Cluster health view for the dashboard: per-node state, quorum,
        chain validity, checkpoint validity, latest sequence."""
        per = {}
        for n in self.nodes:
            v = n.verify() if n.online else {"ok": None, "why": "OFFLINE"}
            per[f"node{n.node_id}"] = {"online": n.online, "rows": len(n.rows),
                                       "checkpoints": len(n.checkpoints),
                                       "chain_ok": v.get("ok"), "why": v.get("why")}
        online_n = sum(1 for n in self.nodes if n.online)
        cps = self.nodes[0].checkpoints
        cp_ok = True
        for cp in cps:
            if self.authority.verify_checkpoint_with(
                    {"root": cp["root"], "up_to_seq": cp["up_to_seq"],
                     "sigs": cp.get("sigs", [])}) < 2:
                cp_ok = False
        return {"nodes": per, "online": online_n, "quorum_needed": self.QUORUM,
                "quorum_ok": online_n >= self.QUORUM,
                "write_state": "AVAILABLE" if online_n >= self.QUORUM else "WRITE BLOCKED",
                "latest_seq": self.seq,
                "checkpoint_sigs_ok": cp_ok}

    def automated_recovery_test(self) -> dict:
        """Item 18 — the full DR drill, one call:
        corrupt node0 (edit) → detect → heal from healthy majority → verify
        chain + Merkle checkpoints → node rejoins → cluster healthy."""
        if len(self.nodes[0].rows) < 2:
            return {"ok": False, "steps": [],
                    "why": "need ≥2 ledger rows to drill recovery — publish something first"}
        steps = []
        victim = 0
        r = self.attack_edit_row(victim, max(0, len(self.nodes[victim].rows) - 2))
        steps.append({"step": "corrupt node0 (edit payload)", "detected": bool(r["ok"]),
                      "detail": r["why"]})
        h = self.heal(victim)
        steps.append({"step": "identify healthy majority + rebuild node0",
                      "ok": bool(h["ok"]), "detail": h["why"]})
        v = self.nodes[victim].verify()
        steps.append({"step": "verify hash chain after rebuild", "ok": bool(v["ok"]),
                      "detail": v["why"]})
        cps_ok = all(self.authority.verify_checkpoint_with(
            {"root": cp["root"], "up_to_seq": cp["up_to_seq"], "sigs": cp.get("sigs", [])}) >= 2
            for cp in self.nodes[victim].checkpoints)
        steps.append({"step": "verify Merkle checkpoint signatures", "ok": bool(cps_ok),
                      "detail": f"{len(self.nodes[victim].checkpoints)} checkpoints, 2-of-3 sigs"})
        hv = self.health()
        steps.append({"step": "node rejoins — cluster healthy", "ok": hv["quorum_ok"] and hv["checkpoint_sigs_ok"],
                      "detail": f"{hv['online']}/3 online · {hv['write_state']}"})
        ok = all(s.get("ok", s.get("detected", False)) for s in steps)
        return {"ok": ok, "steps": steps}

    def export_checkpoint(self) -> dict:
        """Item 19 — externalized checkpoint file: sequence, merkle root,
        previous checkpoint hash, timestamp, authority signatures. An external
        verifier checks ledger DB + this file without trusting the DB alone."""
        up_to = min(len(n.rows) for n in self.nodes if n.online) or len(self.nodes[0].rows)
        root = self.nodes[0].merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        prev_h = "00" * 32
        if self.nodes[0].checkpoints:
            last = self.nodes[0].checkpoints[-1]
            prev_h = hashlib.sha3_256(
                (str(last.get('up_to_seq')) + last.get('root')).encode()).hexdigest()
        export = {
            "type": "traceseal_checkpoint",
            "sequence": up_to,
            "merkle_root": root,
            "previous_checkpoint_hash": prev_h,
            "timestamp": time.time(),
            "authority_signatures": cp["sigs"],
            "chain_length": len(self.nodes[0].rows),
        }
        import os as _os
        out_dir = _os.path.join(_os.path.dirname(self.dirpath), "checkpoints")
        _os.makedirs(out_dir, exist_ok=True)
        out = _os.path.join(out_dir, f"checkpoint_{up_to:06d}.json")
        with open(out, "w") as f:
            json.dump(export, f, indent=2)
        # also record on the ledger that an externalization happened
        self.append("checkpoint_export", {"sequence": up_to, "root": root[:16] + "…",
                                          "file": _os.path.basename(out)})
        return export
