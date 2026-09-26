"""TraceSeal ledger — SHA3-256 prev-hash chain + Merkle checkpoints, replicated
across 3 local nodes with quorum append (the "DLT gap" build item). A single
admin tampering with one node is overruled by the other two.
"""
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request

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

    def __init__(self, node_id: int, dirpath: str, fname: str = None):
        self.node_id = node_id
        self.path = os.path.join(dirpath, fname or f"node{node_id}.json")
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


class NodeUnreachable(ConnectionError):
    """A ledger node process did not answer (killed, crashed, or never started)."""


class RemoteLedgerNode:
    """Proxy for one node_server.py process. Same attribute/method surface as
    LedgerNode: `.rows` / `.checkpoints` read live from the process,
    mutations go over loopback RPC. Unreachable processes raise
    NodeUnreachable — the network treats that as a failed replica, never as
    a silent OK (quorum math stays honest)."""

    def __init__(self, node_id: int, port: int, timeout: float = 10.0):
        self.node_id = node_id
        self.port = port
        self.timeout = timeout
        self.online = True   # logical flag; process death is detected by reachability
        self.path = None     # (no local file — the process owns its store)

    def _op(self, op: str, **kw):
        url = f"http://127.0.0.1:{self.port}/op"
        try:
            req = urllib.request.Request(
                url, data=json.dumps({"op": op, **kw}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                res = json.loads(r.read().decode())
        except Exception as e:
            raise NodeUnreachable(f"node{self.node_id} unreachable: {e!r}")
        if not res.get("ok", True):
            raise NodeUnreachable(f"node{self.node_id} refused {op}: {res.get('why')}")
        return res

    def ping(self) -> bool:
        try:
            return bool(self._op("ping").get("ok"))
        except NodeUnreachable:
            return False

    @property
    def rows(self):
        return self._op("get_state")["rows"]

    @property
    def checkpoints(self):
        return self._op("get_state")["checkpoints"]

    def replicate(self, row: dict) -> bool:
        if not self.online:
            return False
        return bool(self._op("replicate", row=row).get("accepted", False))

    def verify(self) -> dict:
        return self._op("verify")["result"]

    def merkle_root(self, up_to: int) -> str:
        return self._op("merkle_root", up_to=up_to)["root"]

    def last_hash(self) -> str:
        return self._op("last_hash")["hash"]

    def append_checkpoint(self, cp: dict) -> dict:
        return self._op("append_checkpoint", cp=cp)

    def identity(self) -> dict:
        """This node's independent identity (id + ML-DSA public key)."""
        return self._op("identity")

    def vote_checkpoint(self, root: str, up_to: int) -> dict:
        """Ask the node process to countersign a checkpoint it stores."""
        return self._op("vote_checkpoint", root=root, up_to=up_to)

    def set_state(self, rows: list, checkpoints: list) -> dict:
        return self._op("set_state", rows=rows, checkpoints=checkpoints)

    def set_online(self, online: bool) -> dict:
        self.online = bool(online)
        try:
            return self._op("set_online", online=bool(online))
        except NodeUnreachable:
            return {"ok": True, "online": self.online}

    def tamper_delete(self, i: int):
        self._op("tamper_delete", i=i)

    def tamper_edit(self, i: int):
        self._op("tamper_edit", i=i)

    def tamper_reorder(self, i: int):
        self._op("tamper_reorder", i=i)

    def tamper_truncate_tail(self):
        self._op("tamper_truncate")

    def _persist(self):
        self.ping()  # no-op: the node process persists on every mutation


def struct_time_pack(ts: float) -> bytes:
    import struct
    return struct.pack("<d", ts)


class LedgerNetwork:
    """3 replicated nodes + quorum append + station time + checkpoints."""

    QUORUM = 2

    # Canonical DLT event types (PROMPT_SIH §55). Rows are canonicalized
    # (sort_keys JSON) before hashing/signing. Some flows keep their historic
    # row-type names; the mapping below is authoritative:
    #   attest == DECRYPTION_ATTESTED · trace == TRACE_COMPLETED ·
    #   escrow_audit == ESCROW_ACCESS · publish == DOCUMENT_PUBLISHED ·
    #   distribute == DOCUMENT_DISTRIBUTED · enroll == OFFICER_KEY_ENROLLED.
    EVENT_TYPES = (
        "OFFICER_CREATED", "OFFICER_RENEWED", "OFFICER_REVOKED",
        "DOCUMENT_PUBLISHED", "publish",
        "DOCUMENT_DISTRIBUTED", "distribute",
        "DECRYPTION_ATTESTED", "attest",
        "DECRYPTION_RELEASED",
        "station_receipt", "policy_set", "decrypt_denied",
        "TRACE_STARTED", "trace", "TRACE_COMPLETED",
        "ESCROW_ACCESS", "escrow_audit",
        "escrow_request", "escrow_approval", "escrow_release",
        "case_event", "checkpoint_export", "replay_detected",
        "enroll",
    )

    def __init__(self, authority, dirpath: str, distributed: dict = None):
        """Embedded (default): 3 LedgerNode objects in-process — what the
        tests and run_demo exercise. Distributed: {"ports": [p0,p1,p2],
        "spawn": True, "root": <project root>} — one node_server.py OS
        process per replica over loopback RPC (air-gap safe: 127.0.0.1 only).
        Spawned processes are owned here: kill_node/restart_node/close."""
        self.authority = authority
        self.dirpath = dirpath  # checkpoints/exports live beside the node stores
        self.lock = threading.Lock()
        self.distributed = distributed
        self._procs = {}
        if distributed:
            ports = distributed["ports"]
            self.nodes = [RemoteLedgerNode(i, ports[i],
                                           distributed.get("timeout", 10.0))
                          for i in range(3)]
            if distributed.get("spawn"):
                self._spawn_all(distributed)
        else:
            self.nodes = [LedgerNode(i, dirpath) for i in range(3)]
        mx = 0
        for n in self.nodes:
            for r in n.rows:
                if r.get("seq", 0) > mx:
                    mx = r["seq"]
        self.seq = mx
        self.salt = b"traceseal-pn-salt-v1"

    # ------------------------------------------------------- process control
    def _server_cmd(self, i: int, port: int):
        return [sys.executable,
                os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "node_server.py"),
                "--node", str(i), "--dir", self._node_dir(i),
                "--port", str(port)]

    def _node_dir(self, i: int) -> str:
        """Per-node subdirectory (§27): ledger/node-a|node-b|node-c, each with
        its own node.json + identity.json. Adopted one-way from legacy flat
        node{i}.json files so existing stores upgrade in place."""
        names = (self.distributed or {}).get("nodenames",
                                             ["node-a", "node-b", "node-c"])
        d = os.path.join(self.dirpath, names[i])
        os.makedirs(d, exist_ok=True)
        if not os.path.exists(os.path.join(d, "node.json")):
            legacy = os.path.join(self.dirpath, f"node{i}.json")
            if os.path.exists(legacy):
                # MOVE (not copy): exactly one live copy must exist, or
                # embedded-flat and distributed-subdir stores silently fork.
                try:
                    os.replace(legacy, os.path.join(d, "node.json"))
                except Exception:
                    import shutil
                    shutil.copy2(legacy, os.path.join(d, "node.json"))
        return d

    def _spawn_one(self, i: int):
        root = (self.distributed or {}).get("root") or os.getcwd()
        self._procs[i] = subprocess.Popen(
            self._server_cmd(i, self.nodes[i].port), cwd=root,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _spawn_all(self, distributed: dict):
        for i in range(3):
            self._spawn_one(i)
        deadline = time.time() + distributed.get("spawn_timeout", 25.0)
        for n in self.nodes:
            while not n.ping():
                if time.time() > deadline:
                    raise RuntimeError(
                        f"ledger node{n.node_id} did not come up "
                        f"(port {n.port}) — is something else bound there?")
                time.sleep(0.2)

    def _up(self, n) -> bool:
        """Effective availability: logical flag AND (for remotes) reachability."""
        if not n.online:
            return False
        if isinstance(n, RemoteLedgerNode):
            return n.ping()
        return True

    @property
    def primary(self):
        """Reference replica for reads: the first node that is up and answers.
        Reads were hard-wired to node0, so killing node0 turned every trace,
        checkpoint and export into a 500 while quorum still held."""
        for n in self.nodes:
            if not self._up(n):
                continue
            try:
                n.rows
                return n
            except NodeUnreachable:
                continue
        return self.nodes[0]

    def kill_node(self, node: int) -> dict:
        """SIGKILL a spawned node process — the live-failure demo. The other
        two keep quorum; the victim's disk store survives for restart+heal."""
        p = self._procs.get(node)
        if p is None:
            return {"ok": False,
                    "why": f"node{node} is not a spawned process here"}
        p.kill()  # SIGKILL on POSIX, TerminateProcess on Windows
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        self._procs.pop(node, None)
        alive = sum(1 for n in self.nodes if self._up(n))
        return {"ok": True,
                "why": f"node{node} process KILLED → {alive}/3 alive · "
                       f"{'QUORUM AVAILABLE' if alive >= self.QUORUM else 'WRITE BLOCKED'}"}

    def restart_node(self, node: int) -> dict:
        """Respawn a killed node process (reloads its disk store) and heal it
        from the healthy majority — the full crash-recovery story in one call."""
        if not self.distributed:
            return {"ok": False, "why": "embedded ledger has no processes"}
        if node in self._procs:
            return {"ok": False, "why": f"node{node} process still running — kill it first"}
        self._spawn_one(node)
        deadline = time.time() + 25.0
        while not self.nodes[node].ping():
            if time.time() > deadline:
                return {"ok": False, "why": f"node{node} did not restart"}
            time.sleep(0.2)
        h = self.heal(node)
        return {"ok": h["ok"],
                "why": f"node{node} process restarted; {h['why']}"}

    def close(self):
        """Terminate owned node processes (test teardown / shutdown)."""
        for i, p in list(self._procs.items()):
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
            self._procs.pop(i, None)

    def append(self, rtype: str, payload: dict, ts=None) -> dict:
        """Station-coordinated quorum append. Returns {ack, seq, row, acked_by}."""
        with self.lock:
            # monotonic seq: never reuse a seq that already exists on any node
            # (restart/heal previously reset a pure counter and duplicated seqs).
            mx = self.seq
            for n in self.nodes:
                try:
                    rows = n.rows
                except NodeUnreachable:
                    continue
                for r in rows:
                    if r.get("seq", 0) > mx:
                        mx = r["seq"]
            self.seq = mx + 1
            seq = self.seq
            ts = ts if ts is not None else time.time()
            payload_bytes = json.dumps(payload, sort_keys=True).encode()
            payload_hash = SHA256(payload_bytes).hex()
            acks = []
            for attempt in range(2):  # retry once with fresh prev from a synced node
                up = [n for n in self.nodes if self._up(n)]
                if not up:
                    return {"ack": False, "seq": seq, "row": {},
                            "acked_by": acks}
                synced = max(up, key=lambda n: len(n.rows))
                prev_h = synced.last_hash()
                row = {"seq": seq, "ts": ts, "prev_h": prev_h, "payload_hash": payload_hash,
                       "type": rtype, "payload": payload_bytes.decode()}
                row["h"] = LedgerNode.row_hash(seq, ts, prev_h, payload_hash, rtype)
                acks = []
                for n in self.nodes:
                    try:
                        if n.replicate(row):
                            acks.append(n.node_id)
                    except NodeUnreachable:
                        continue  # dead replica: quorum math, not an error
                if len(acks) >= self.QUORUM:
                    return {"ack": True, "seq": seq, "row": row, "acked_by": acks}
            return {"ack": False, "seq": seq, "row": row, "acked_by": acks}

    def _store_checkpoint(self, n, up_to: int, root: str, sigs) -> None:
        cp = {"up_to_seq": up_to, "root": root, "sigs": sigs}
        if isinstance(n, RemoteLedgerNode):
            try:
                v = n.vote_checkpoint(root, up_to)
                cp["node_votes"] = {v["id"]: v["sig"]}
                n.append_checkpoint(cp)
            except NodeUnreachable:
                pass  # dead replica misses this checkpoint; heal covers it
        else:
            n.checkpoints.append(cp)
            n._persist()

    def checkpoint(self) -> dict:
        up = [n for n in self.nodes if self._up(n)]
        up_to = min([len(n.rows) for n in up], default=0) \
            or len(self.primary.rows)
        # up_to is a ROW COUNT; coverage check uses row counts, not seq numbers
        # (seq is monotonic but may skip after restarts — never equate the two).
        root = self.primary.merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        for n in self.nodes:
            if n.online:
                self._store_checkpoint(n, up_to, root, cp["sigs"])
        return cp

    def auto_checkpoint(self) -> dict:
        """Seal a fresh 2-of-3 checkpoint over the current chain (the tracer
        calls this when the newest attestation predates checkpoint coverage, so
        a live trace always demonstrates signed Merkle coverage). No-op if empty."""
        online = [n for n in self.nodes if self._up(n)]
        if not online:
            return {"ok": False, "why": "all nodes offline"}
        try:
            up_to = min(len(n.rows) for n in online)
        except NodeUnreachable:
            return {"ok": False, "why": "quorum unreachable mid-checkpoint"}
        if up_to == 0:
            return {"ok": False, "why": "no rows to cover"}
        try:
            root = self.primary.merkle_root(up_to)
        except NodeUnreachable:
            root = online[0].merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        for n in online:
            self._store_checkpoint(n, up_to, root, cp["sigs"])
        return {"ok": True, "why": f"checkpoint sealed: up_to={up_to} rows, "
                                   f"root={root[:12]}…, sigs 2-of-3"}

    def latest_checkpoint_covering(self, seq: int):
        """Return the newest checkpoint whose row-count covers `seq`.
        Seq here is the attestation row's seq; coverage is approximated by
        row count since seq is monotonic-increasing with rows."""
        best = None
        try:
            cps0 = self.primary.checkpoints
        except NodeUnreachable:
            cps0 = []
            for n in self.nodes[1:]:
                try:
                    cps0 = n.checkpoints
                    break
                except NodeUnreachable:
                    continue
        for cp in cps0:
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
        # find row index of seq
        idx = next((i for i, r in enumerate(self.primary.rows)
                    if r.get("seq") == seq), None)
        if idx is not None and best["up_to_seq"] > idx:
            return best
        return None

    def verify_all(self) -> dict:
        out = {}
        for n in self.nodes:
            name = f"node{n.node_id}"
            if not n.online:
                out[name] = {"ok": None, "why": "OFFLINE"}
                continue
            try:
                out[name] = n.verify()
            except NodeUnreachable:
                out[name] = {"ok": False,
                             "why": f"node{n.node_id} process UNREACHABLE (killed?) — "
                                    "restart it, then heal"}
                continue
            # checkpoint signature enforcement (2-of-3) — previously unchecked.
            try:
                cps = n.checkpoints
            except NodeUnreachable:
                out[name] = {"ok": False,
                             "why": f"node{n.node_id} process UNREACHABLE (killed?) — "
                                    "restart it, then heal"}
                continue
            for cp in cps:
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
        # cross-node equality (unreachable replicas are skipped, not compared)
        ref = self.primary
        try:
            h0 = [r["h"] for r in ref.rows]
        except NodeUnreachable:
            h0 = None
        for n in self.nodes:
            if n is ref or not n.online:
                continue
            try:
                hn = [r["h"] for r in n.rows]
            except NodeUnreachable:
                out["divergence"] = {"ok": False,
                                     "why": f"node{n.node_id} UNREACHABLE (killed?) — "
                                            "restart it, then heal"}
                continue
            if h0 is not None and hn != h0:
                out["divergence"] = {"ok": False, "why": f"node{n.node_id} diverges from node{ref.node_id}"}
        return out

    # -- attack lab ---------------------------------------------------------
    # (row indexes are clamped: the UI sends row=-1 meaning "a recent row",
    # and an empty ledger reports honestly instead of IndexError)
    def attack_delete_row(self, node: int, i: int) -> dict:
        try:
            rows = self.nodes[node].rows
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        if not rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 1))
        try:
            self.nodes[node].tamper_delete(i)
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def attack_edit_row(self, node: int, i: int) -> dict:
        try:
            rows = self.nodes[node].rows
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        if not rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 1))
        try:
            self.nodes[node].tamper_edit(i)
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def attack_reorder(self, node: int, i: int) -> dict:
        try:
            nrows = len(self.nodes[node].rows)
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        if nrows < 2:
            return {"ok": False, "why": "need ≥2 rows to reorder — publish something first"}
        i = max(0, min(i, len(self.nodes[node].rows) - 2))
        try:
            self.nodes[node].tamper_reorder(i)
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def attack_truncate_tail(self, node: int) -> dict:
        try:
            rows = self.nodes[node].rows
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        if not rows:
            return {"ok": False, "why": "ledger is empty — publish something first"}
        try:
            self.nodes[node].tamper_truncate_tail()
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def attack_forged_checkpoint(self) -> dict:
        ref = None
        for n in self.nodes:
            try:
                ref = n
                _ = len(n.rows)
                break
            except NodeUnreachable:
                continue
        if ref is None:
            return {"ok": False, "why": "all nodes unreachable — nothing to forge against"}
        up_to = max(1, len(ref.rows))
        root = ref.merkle_root(up_to)
        forged = self.authority.forge_checkpoint_single_key(bytes.fromhex(root), up_to)
        ok = self.authority.verify_checkpoint_with(forged)
        return {"ok": ok < 2, "why": f"forged checkpoint → {ok} of 2 signatures valid → "
                                      f"{'REJECTED' if ok < 2 else 'ACCEPTED (?!)'}"}

    def _detection(self, node: int) -> dict:
        try:
            res = self.nodes[node].verify()
        except NodeUnreachable:
            res = {"ok": False, "why": f"node{node} process UNREACHABLE"}
        cross = self.verify_all()
        detected = not res["ok"] or "divergence" in cross
        why = res["why"] if not res["ok"] else cross.get("divergence", {}).get(
            "why", f"node{node} diverges from quorum (cross-node comparison)")
        return {"ok": detected, "why": f"tamper on node{node} → {why}"}

    def heal(self, node: int) -> dict:
        """Quorum recovery: rebuild a tampered node from a replica whose chain
        verifies. Demonstrates why distribution beats a single ledger file."""
        donor = None
        for n in self.nodes:
            if not n.online or n.node_id == node:
                continue
            try:
                ok = n.verify()["ok"]
            except NodeUnreachable:
                continue
            if ok:
                donor = n
                break
        if donor is None:
            return {"ok": False, "why": "no clean donor node — quorum lost"}
        victim = self.nodes[node]
        try:
            drows = json.loads(json.dumps(donor.rows))
            dcps = json.loads(json.dumps(donor.checkpoints))
            if isinstance(victim, RemoteLedgerNode):
                victim.set_state(drows, dcps)
            else:
                victim.rows = drows
                victim.checkpoints = dcps
                victim._persist()
            res = victim.verify()
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE — restart it first"}
        return {"ok": res["ok"], "why": f"node{node} rebuilt from node{donor.node_id}: {res['why']}"}

    def status(self) -> dict:
        out = {}
        for n in self.nodes:
            try:
                out[f"node{n.node_id}"] = {"rows": len(n.rows), "online": n.online,
                                          "checkpoints": len(n.checkpoints)}
            except NodeUnreachable:
                out[f"node{n.node_id}"] = {"rows": "?", "online": n.online,
                                          "checkpoints": "?",
                                          "note": "process UNREACHABLE"}
        return out

    def rows_view(self, limit=200):
        try:
            rows = self.nodes[0].rows
        except NodeUnreachable:
            for n in self.nodes[1:]:
                try:
                    rows = n.rows
                    break
                except NodeUnreachable:
                    continue
            else:
                return []
        return list(reversed(rows[-limit:]))

    # ------------------------------------------------------------- node lifecycle (item 17/18)
    def set_node_state(self, node: int, online: bool) -> dict:
        """Simulate a node going OFFLINE / rejoining. Quorum math reacts live:
        3 online → 3/3 · 1 offline → 2/3 QUORUM AVAILABLE · 2 offline → WRITE BLOCKED."""
        n = self.nodes[node]
        if isinstance(n, RemoteLedgerNode):
            try:
                n.set_online(bool(online))  # sets proxy flag + process flag
            except NodeUnreachable:
                n.online = bool(online)
        else:
            n.online = bool(online)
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
            if not n.online:
                v = {"ok": None, "why": "OFFLINE"}
            else:
                try:
                    v = n.verify()
                except NodeUnreachable:
                    v = {"ok": False, "why": "process UNREACHABLE"}
            try:
                nrows, ncps = len(n.rows), len(n.checkpoints)
            except NodeUnreachable:
                nrows, ncps = "?", "?"
            entry = {"online": n.online, "rows": nrows,
                     "checkpoints": ncps,
                     "chain_ok": v.get("ok"), "why": v.get("why")}
            if isinstance(n, RemoteLedgerNode):
                try:
                    ident = n.identity()
                    entry["node_id"] = ident["id"]
                    entry["node_key"] = ident["pk"][:16] + "…"
                except NodeUnreachable:
                    entry["node_id"] = f"NODE-{n.node_id}?"
            per[f"node{n.node_id}"] = entry
        online_n = sum(1 for n in self.nodes if self._up(n))
        try:
            cps = self.primary.checkpoints
        except NodeUnreachable:
            cps = []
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
        ref = self.primary
        up_to = min(len(n.rows) for n in self.nodes if self._up(n)) or len(ref.rows)
        root = ref.merkle_root(up_to)
        cp = self.authority.sign_checkpoint(bytes.fromhex(root), up_to)
        prev_h = "00" * 32
        if ref.checkpoints:
            last = ref.checkpoints[-1]
            prev_h = hashlib.sha3_256(
                (str(last.get('up_to_seq')) + last.get('root')).encode()).hexdigest()
        export = {
            "type": "traceseal_checkpoint",
            "sequence": up_to,
            "merkle_root": root,
            "previous_checkpoint_hash": prev_h,
            "timestamp": time.time(),
            "authority_signatures": cp["sigs"],
            "chain_length": len(ref.rows),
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
