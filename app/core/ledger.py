"""TraceSeal ledger — SHA3-256 prev-hash chain + Merkle checkpoints, replicated
across 3 local nodes with quorum append (the "DLT gap" build item). A single
admin tampering with one node is overruled by the other two.

Trust model (v2):
* The authoritative chain is the one a MAJORITY (>= 2 of 3) of the reachable
  nodes hold byte-for-byte AND that verifies. Appends extend that head, reads
  come from a majority member, and heal rebuilds a node from it. A node that
  merely passes its own self-check is never trusted on its own.
* Checkpoints are signed by the LEDGER NODES' own ML-DSA-65 identity keys
  (one keypair per node, in that node's directory). A node signs only a
  Merkle root it has recomputed over its own chain. Node public keys are
  pinned in `node_roster.json` (trust on first use); a node whose identity
  key changes later is flagged and its signatures stop counting.
* Station receipts (co-signature over the trusted time of an attestation)
  are signed by the same node keys, only by nodes holding that row.
* Distributed mode: node RPC is authenticated with HMAC-SHA256 under a
  per-cluster secret (`cluster.secret`), with a timestamp window and a
  single-use nonce; responses are authenticated too.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from dilithium_py.ml_dsa import ML_DSA_65

# Local hash helpers (identical to crypto.SHA3/SHA256) so the ledger does not
# depend on the authority module.
SHA3 = lambda b: hashlib.sha3_256(b).digest()      # noqa: E731
SHA256 = lambda b: hashlib.sha256(b).digest()      # noqa: E731

CHECKPOINT_DOMAIN = b"TraceSeal/ledger-checkpoint/v2\x00"
RECEIPT_DOMAIN = b"TraceSeal/station-receipt/v2\x00"
RPC_DOMAIN = b"TraceSeal/node-rpc/v1"
RPC_WINDOW_MS = 30_000          # request timestamp must be within +/- 30 s
STATION_BINDS_LEN = 96          # doc_hash32 | session16 | commit32 | u64 ms | u64 seq
MAX_SEQ = 2 ** 62               # seqs above this are treated as hostile


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s) -> bytes:
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    return base64.b64decode(s, validate=True)


def _merkle_root(hashes):
    layer = list(hashes)
    if not layer:
        return b""
    while len(layer) > 1:
        layer = [SHA3(layer[i] + layer[i + 1]) if i + 1 < len(layer) else layer[i]
                 for i in range(0, len(layer), 2)]
    return layer[0]


def checkpoint_message(root_hex: str, up_to: int) -> bytes:
    """Bytes a node signs for a checkpoint (domain-separated from receipts)."""
    return CHECKPOINT_DOMAIN + bytes.fromhex(root_hex) + struct.pack("<Q", int(up_to))


def receipt_message(binds: bytes) -> bytes:
    """Bytes a node signs for a station receipt."""
    return RECEIPT_DOMAIN + bytes(binds)


def rpc_mac(secret: bytes, node_id: int, t_ms: int, nonce: str, body: bytes) -> str:
    """HMAC-SHA256 over one RPC request, bound to the target node."""
    msg = RPC_DOMAIN + f"|req|node{int(node_id)}|{int(t_ms)}|{nonce}|".encode() + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def rpc_resp_mac(secret: bytes, nonce: str, body: bytes) -> str:
    """HMAC-SHA256 over one RPC response, bound to the request nonce."""
    msg = RPC_DOMAIN + f"|resp|{nonce}|".encode() + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def _create_exclusive(path: str, data: bytes) -> bool:
    """Create `path` with mode 0600 only if absent. True if we created it."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)   # no-op on Windows
    except Exception:
        pass
    return True


def load_or_create_secret(path: str) -> bytes:
    """Per-cluster RPC secret: 32 random bytes, hex on disk, 0600, first boot."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    _create_exclusive(path, secrets.token_hex(32).encode())
    with open(path, "rb") as f:
        raw = f.read().strip()
    key = bytes.fromhex(raw.decode())
    if len(key) < 32:
        raise RuntimeError(f"cluster secret at {path} is too short")
    return key


def load_or_create_identity(dirpath: str, node_id: int):
    """Per-node ML-DSA-65 identity keypair in the node's OWN directory
    (identity.json, 0600, generated once). Returns (id, pk, private key)."""
    os.makedirs(dirpath, exist_ok=True)
    ipath = os.path.join(dirpath, "identity.json")
    if not os.path.exists(ipath):
        pk, priv = ML_DSA_65.keygen()
        rec = {"id": f"NODE-{node_id}", "pk": _b64(pk),
               "sk": _b64(priv)}  # node's own signing key, file is 0600 (never an officer key)
        _create_exclusive(ipath, json.dumps(rec).encode())
    with open(ipath) as f:
        d = json.load(f)
    return d["id"], _unb64(d["pk"]), _unb64(d["sk"])  # node identity record, 0600


def struct_time_pack(ts: float) -> bytes:
    return struct.pack("<d", ts)


def row_hash(seq: int, ts: float, prev_h: str, payload_hash: str, rtype: str) -> str:
    b = int(seq).to_bytes(8, "little") + struct_time_pack(ts) + \
        bytes.fromhex(prev_h) + bytes.fromhex(payload_hash) + rtype.encode()
    return SHA3(b).hex()


def verify_rows(rows) -> dict:
    """Recompute the whole prev-hash chain. Never trusts a node's self-report
    and never raises on malformed input (a hostile node can send anything)."""
    prev = "00" * 32
    try:
        for i, r in enumerate(rows):
            if r["prev_h"] != prev:
                return {"ok": False, "why": f"chain broken at row {i} (prev-hash mismatch)"}
            if SHA256(r["payload"].encode()).hex() != r["payload_hash"]:
                return {"ok": False, "why": f"chain broken at row {i} (payload hash mismatch)"}
            if not (0 <= int(r["seq"]) < MAX_SEQ):
                return {"ok": False, "why": f"chain broken at row {i} (seq out of range)"}
            h = row_hash(r["seq"], r["ts"], r["prev_h"], r["payload_hash"], r["type"])
            if h != r["h"]:
                return {"ok": False, "why": f"chain broken at row {i} (hash mismatch)"}
            prev = r["h"]
    except Exception as e:
        return {"ok": False, "why": f"malformed chain ({type(e).__name__})"}
    return {"ok": True, "why": f"chain OK ({len(rows)} rows)"}


def _rows_digest(rows) -> str:
    return SHA3(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hex()


def _clean_cp(cp: dict) -> dict:
    return {"root": cp["root"], "up_to_seq": int(cp["up_to_seq"]),
            "sigs": [{"id": s["id"], "sig": s["sig"]} for s in cp.get("sigs") or []
                     if isinstance(s, dict) and "id" in s and "sig" in s]}


class LedgerNode:
    """One replica. Persists rows to JSON; verifies its own chain on every read.
    With `identity_dir`, the node owns an ML-DSA-65 identity keypair there and
    can countersign checkpoints / station receipts over ITS OWN chain."""

    def __init__(self, node_id: int, dirpath: str, fname: str = None,
                 identity_dir: str = None):
        self.node_id = node_id
        self.path = os.path.join(dirpath, fname or f"node{node_id}.json")
        self.rows = []
        self.checkpoints = []
        self.online = True
        self._ident = load_or_create_identity(identity_dir, node_id) \
            if identity_dir else None
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                d = json.load(f)
            self.rows = d.get("rows", [])
            self.checkpoints = d.get("checkpoints", [])

    def _persist(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"rows": self.rows, "checkpoints": self.checkpoints}, f)
        os.replace(tmp, self.path)

    # -- chain -------------------------------------------------------------
    row_hash = staticmethod(row_hash)

    def last_hash(self) -> str:
        return self.rows[-1]["h"] if self.rows else "00" * 32

    def replicate(self, row: dict) -> bool:
        """Accept a row only if it continues OUR local chain (prev matches).
        The row is deep-copied: each replica must hold INDEPENDENT state, or a
        local tamper would silently 'propagate' to every node via aliases."""
        if not self.online:
            return False
        row = json.loads(json.dumps(row))  # independent copy per replica
        try:
            if row["prev_h"] != self.last_hash():
                return False
            if SHA256(row["payload"].encode()).hex() != row["payload_hash"]:
                return False
            expect = self.row_hash(row["seq"], row["ts"], row["prev_h"],
                                   row["payload_hash"], row["type"])
        except Exception:
            return False
        if expect != row["h"]:
            return False
        self.rows.append(row)
        self._persist()
        return True

    def verify_chain(self) -> dict:
        return verify_rows(self.rows)

    def verify(self) -> dict:
        v = verify_rows(self.rows)
        if not v["ok"]:
            return v
        for cp in self.checkpoints:
            try:
                ok = self.merkle_root(int(cp["up_to_seq"])) == cp["root"] and \
                    int(cp["up_to_seq"]) <= len(self.rows)
            except Exception:
                ok = False
            if not ok:
                return {"ok": False, "why": f"merkle mismatch at checkpoint covering "
                                            f"{cp.get('up_to_seq')} rows"}
        return {"ok": True, "why": f"chain + {len(self.checkpoints)} checkpoints OK "
                                   f"({len(self.rows)} rows)"}

    def merkle_root(self, up_to: int) -> str:
        return _merkle_root([bytes.fromhex(r["h"]) for r in self.rows[:up_to]]).hex()

    # -- node identity + countersignatures -----------------------------------
    def identity(self) -> dict:
        if self._ident is None:
            raise RuntimeError(f"node{self.node_id} has no identity key")
        return {"id": self._ident[0], "pk": _b64(self._ident[1])}

    def _sign(self, msg: bytes) -> dict:
        nid, _pk, priv = self._ident
        return {"id": nid, "sig": _b64(ML_DSA_65.sign(priv, msg))}

    def _refuse(self, why: str) -> dict:
        nid = self._ident[0] if self._ident else f"NODE-{self.node_id}"
        return {"id": nid, "refused": why}

    def sign_checkpoint(self, root: str, up_to: int) -> dict:
        """Countersign (root, up_to) ONLY if this node recomputes the same
        Merkle root over its own verified chain. Returns {"id","sig"} or
        {"id","refused": why}."""
        if self._ident is None:
            return self._refuse("no identity key")
        if not self.online:
            return self._refuse("node offline")
        try:
            up_to = int(up_to)
            bytes.fromhex(root)
        except Exception:
            return self._refuse("malformed checkpoint request")
        if not 1 <= up_to <= len(self.rows):
            return self._refuse(f"up_to={up_to} outside my chain ({len(self.rows)} rows)")
        v = self.verify_chain()
        if not v["ok"]:
            return self._refuse(f"my own chain fails verification: {v['why']}")
        mine = self.merkle_root(up_to)
        if mine != root:
            return self._refuse(f"root mismatch: my chain gives {mine[:12]}… "
                                f"for {up_to} rows, asked to sign {str(root)[:12]}…")
        return self._sign(checkpoint_message(root, up_to))

    def sign_receipt(self, binds: bytes, seq: int) -> dict:
        """Co-sign a station receipt only if the binds describe a row this
        node holds: same seq, same trusted time (ms), same session id and
        watermark commitment, and a published doc_hash on this chain."""
        if self._ident is None:
            return self._refuse("no identity key")
        if not self.online:
            return self._refuse("node offline")
        binds = bytes(binds)
        if len(binds) != STATION_BINDS_LEN:
            return self._refuse(f"binds must be the {STATION_BINDS_LEN}-byte station layout")
        doc_hash, sid, commit, at_ms, bseq = struct.unpack("<32s16s32sQQ", binds)
        if bseq != int(seq):
            return self._refuse("binds seq does not match requested seq")
        v = self.verify_chain()
        if not v["ok"]:
            return self._refuse(f"my own chain fails verification: {v['why']}")
        idx = next((i for i, r in enumerate(self.rows) if r.get("seq") == int(seq)), None)
        if idx is None:
            return self._refuse(f"no row with seq {seq} on my chain")
        row = self.rows[idx]
        try:
            p = json.loads(row["payload"])
        except Exception:
            return self._refuse("row payload unreadable")
        if int(row["ts"] * 1000) != at_ms:
            return self._refuse("trusted time in binds does not match my row")
        if str(p.get("session_id", "")).lower() != sid.hex() or \
                str(p.get("pn_commit", "")).lower() != commit.hex():
            return self._refuse("session/commitment in binds does not match my row")
        doc_id = p.get("doc_id")
        published = False
        for r in self.rows[:idx]:
            if r.get("type") not in ("publish", "DOCUMENT_PUBLISHED"):
                continue
            try:
                q = json.loads(r["payload"])
            except Exception:
                continue
            if q.get("doc_id") == doc_id and \
                    str(q.get("doc_hash", "")).lower() == doc_hash.hex():
                published = True
                break
        if not published:
            return self._refuse("doc_hash in binds was never published on my chain")
        return self._sign(receipt_message(binds))

    def add_checkpoint(self, cp: dict) -> bool:
        """Store a checkpoint only if its root matches OUR chain."""
        try:
            cp = _clean_cp(cp)
            if not 1 <= cp["up_to_seq"] <= len(self.rows):
                return False
            if self.merkle_root(cp["up_to_seq"]) != cp["root"]:
                return False
        except Exception:
            return False
        for c in self.checkpoints:
            if c.get("up_to_seq") == cp["up_to_seq"] and c.get("root") == cp["root"]:
                return True  # already held
        self.checkpoints.append(cp)
        self._persist()
        return True

    append_checkpoint = add_checkpoint

    def set_state(self, rows: list, checkpoints: list) -> dict:
        self.rows = json.loads(json.dumps(rows))
        self.checkpoints = json.loads(json.dumps(checkpoints or []))
        self._persist()
        return self.verify()

    def get_state(self) -> dict:
        return {"rows": self.rows, "checkpoints": self.checkpoints,
                "online": self.online}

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
    """A ledger node process did not answer (killed, crashed, never started,
    or failed RPC authentication)."""


class RemoteLedgerNode:
    """Proxy for one node_server.py process. Same attribute/method surface as
    LedgerNode: `.rows` / `.checkpoints` read live from the process,
    mutations go over loopback RPC. Every request carries an HMAC under the
    cluster secret and every response must carry one back. Unreachable or
    unauthenticated processes raise NodeUnreachable — the network treats that
    as a failed replica, never as a silent OK (quorum math stays honest)."""

    def __init__(self, node_id: int, port: int, timeout: float = 10.0,
                 secret: bytes = None):
        self.node_id = node_id
        self.port = port
        self.timeout = timeout
        self.secret = secret
        self.online = True   # logical flag; process death is detected by reachability
        self.path = None     # (no local file — the process owns its store)

    def signed_request(self, op: str, **kw):
        """(body, headers) for one authenticated request. Exposed for tests."""
        if not self.secret:
            raise NodeUnreachable(f"node{self.node_id}: no cluster secret configured")
        body = json.dumps({"op": op, **kw}).encode()
        t_ms = int(time.time() * 1000)
        nonce = secrets.token_hex(16)
        headers = {"Content-Type": "application/json",
                   "X-TS-Time": str(t_ms), "X-TS-Nonce": nonce,
                   "X-TS-Auth": rpc_mac(self.secret, self.node_id, t_ms, nonce, body)}
        return body, headers

    def _op(self, op: str, **kw):
        url = f"http://127.0.0.1:{self.port}/op"
        body, headers = self.signed_request(op, **kw)
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
                mac = r.headers.get("X-TS-Resp", "")
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(e.read().decode()).get("why")
            except Exception:
                why = f"HTTP {e.code}"
            raise NodeUnreachable(f"node{self.node_id} refused {op}: {why}")
        except Exception as e:
            raise NodeUnreachable(f"node{self.node_id} unreachable: {e!r}")
        if not hmac.compare_digest(mac, rpc_resp_mac(self.secret, headers["X-TS-Nonce"], raw)):
            raise NodeUnreachable(f"node{self.node_id} response NOT authenticated "
                                  "(wrong process on this port?)")
        res = json.loads(raw.decode())
        if not res.get("ok", True):
            raise NodeUnreachable(f"node{self.node_id} refused {op}: {res.get('why')}")
        return res

    def ping(self) -> bool:
        try:
            return bool(self._op("ping").get("ok"))
        except NodeUnreachable:
            return False

    def get_state(self) -> dict:
        r = self._op("get_state")
        return {"rows": r["rows"], "checkpoints": r["checkpoints"],
                "online": r.get("online", True)}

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

    def add_checkpoint(self, cp: dict) -> bool:
        return bool(self._op("add_checkpoint", cp=cp).get("accepted"))

    append_checkpoint = add_checkpoint

    def identity(self) -> dict:
        """This node's independent identity (id + ML-DSA public key)."""
        r = self._op("identity")
        return {"id": r["id"], "pk": r["pk"]}

    def sign_checkpoint(self, root: str, up_to: int) -> dict:
        r = self._op("sign_checkpoint", root=root, up_to=up_to)
        return {k: r[k] for k in ("id", "sig", "refused") if k in r}

    def sign_receipt(self, binds: bytes, seq: int) -> dict:
        r = self._op("sign_receipt", binds=_b64(bytes(binds)), seq=int(seq))
        return {k: r[k] for k in ("id", "sig", "refused") if k in r}

    def set_state(self, rows: list, checkpoints: list) -> dict:
        return self._op("set_state", rows=rows, checkpoints=checkpoints)["result"]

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


class LedgerNetwork:
    """3 replicated nodes + majority-anchored quorum append + node-signed
    checkpoints and station receipts."""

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
        """Embedded (default): 3 LedgerNode objects in-process, each with its
        own directory and identity key. Distributed: {"ports": [p0,p1,p2],
        "spawn": True, "root": <project root>} — one node_server.py OS
        process per replica over authenticated loopback RPC (127.0.0.1 only).
        Spawned processes are owned here: kill_node/restart_node/close.
        `authority` is kept for callers but no longer signs anything here."""
        self.authority = authority
        self.dirpath = dirpath  # checkpoints/exports/roster live beside the node stores
        os.makedirs(dirpath, exist_ok=True)
        self.lock = threading.RLock()
        self.distributed = distributed
        self._procs = {}
        self._verify_cache = {}
        self._sig_cache = {}
        self._merkle_cache = {}
        self.identity_alerts = {}      # slot -> message (identity key changed etc.)
        self._pinned_slots = set()
        self._roster = self._load_roster()
        if distributed:
            self._secret_path = os.path.join(dirpath, "cluster.secret")
            secret = load_or_create_secret(self._secret_path)
            ports = distributed["ports"]
            self.nodes = [RemoteLedgerNode(i, ports[i], distributed.get("timeout", 10.0),
                                           secret=secret)
                          for i in range(3)]
            if distributed.get("spawn"):
                self._spawn_all(distributed)
        else:
            self.nodes = [LedgerNode(i, self._node_dir(i), fname="node.json",
                                     identity_dir=self._node_dir(i))
                          for i in range(3)]
        try:
            self._ensure_roster()
        except Exception:
            pass
        maj = self._majority()
        self.seq = self._max_seq(maj["rows"]) if maj["ok"] else 0
        self.salt = b"traceseal-pn-salt-v1"

    # ------------------------------------------------------- process control
    def _server_cmd(self, i: int, port: int):
        return [sys.executable,
                os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "node_server.py"),
                "--node", str(i), "--dir", self._node_dir(i),
                "--port", str(port), "--secret-file", self._secret_path]

    def _node_dir(self, i: int) -> str:
        """Per-node subdirectory (§27): ledger/node-a|node-b|node-c, each with
        its own node.json + identity.json (embedded AND distributed). Adopted
        one-way from legacy flat node{i}.json files so stores upgrade in place."""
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

    # ------------------------------------------------------- roster (TOFU)
    def _roster_path(self) -> str:
        return os.path.join(self.dirpath, "node_roster.json")

    def _load_roster(self) -> dict:
        try:
            with open(self._roster_path()) as f:
                return json.load(f).get("nodes", {})
        except (FileNotFoundError, ValueError):
            return {}

    def _save_roster(self):
        tmp = self._roster_path() + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"version": 1, "nodes": self._roster}, f, indent=1)
        os.replace(tmp, self._roster_path())

    def _ensure_roster(self):
        """Pin each node's identity key on first sight; flag any later change.
        A flagged node's signatures are verified against the PINNED key, so
        they stop counting — nothing is silently re-trusted."""
        for n in self.nodes:
            if n.node_id in self._pinned_slots:
                continue
            try:
                ident = n.identity()
                nid, pk_b64 = ident["id"], ident["pk"]
                _unb64(pk_b64)
            except (NodeUnreachable, RuntimeError, KeyError, ValueError):
                continue
            entry = self._roster.get(nid)
            slot_owner = next((k for k, v in self._roster.items()
                               if v.get("slot") == n.node_id), None)
            if entry is None and slot_owner is None:
                self._roster[nid] = {"pk": pk_b64, "slot": n.node_id,
                                     "pinned_at": time.time()}
                self._save_roster()
                self.identity_alerts.pop(n.node_id, None)
            elif entry is None:
                self.identity_alerts[n.node_id] = (
                    f"node{n.node_id} now claims identity {nid} but slot was pinned as "
                    f"{slot_owner} — NOT accepted")
            elif entry["pk"] != pk_b64:
                self.identity_alerts[n.node_id] = (
                    f"node{n.node_id} ({nid}) presents a DIFFERENT identity key than the "
                    "pinned one — its signatures are not accepted")
            elif entry.get("slot") != n.node_id:
                self.identity_alerts[n.node_id] = (
                    f"node{n.node_id} presents identity {nid} pinned for "
                    f"node{entry.get('slot')} — duplicated identity")
            else:
                self.identity_alerts.pop(n.node_id, None)
            self._pinned_slots.add(n.node_id)

    def node_roster(self) -> dict:
        """{node_id: public-key prefix} of every pinned node identity."""
        return {nid: v["pk"][:16] + "…" for nid, v in sorted(self._roster.items())}

    # ------------------------------------------------------- signatures
    def _sig_ok(self, nid: str, msg: bytes, sig) -> bool:
        entry = self._roster.get(nid)
        if entry is None:
            return False
        try:
            sigb = _unb64(sig)
        except Exception:
            return False
        key = (nid, entry["pk"][:24], SHA256(msg + sigb))
        hit = self._sig_cache.get(key)
        if hit is None:
            try:
                hit = bool(ML_DSA_65.verify(_unb64(entry["pk"]), msg, sigb))
            except Exception:
                hit = False
            if len(self._sig_cache) > 4096:
                self._sig_cache.clear()
            self._sig_cache[key] = hit
        return hit

    def _count_valid(self, msg: bytes, sigs) -> int:
        """DISTINCT roster ids with a valid signature: a duplicated signature
        counts once, an unknown id counts zero."""
        signers = set()
        for s in sigs or []:
            if not isinstance(s, dict):
                continue
            nid = s.get("id")
            if not isinstance(nid, str) or nid in signers:
                continue
            if self._sig_ok(nid, msg, s.get("sig")):
                signers.add(nid)
        return len(signers)

    def verify_checkpoint(self, cp: dict) -> int:
        """Number of distinct pinned ledger nodes that validly signed cp."""
        try:
            msg = checkpoint_message(cp["root"], int(cp["up_to_seq"]))
        except Exception:
            return 0
        return self._count_valid(msg, cp.get("sigs"))

    def verify_receipt(self, binds: bytes, sigs: list) -> int:
        """Number of distinct pinned ledger nodes that validly co-signed binds."""
        try:
            msg = receipt_message(bytes(binds))
        except Exception:
            return 0
        return self._count_valid(msg, sigs)

    def station_receipt(self, binds: bytes, seq: int) -> list:
        """Each reachable node holding row `seq` co-signs `binds` (it checks the
        binds against its own row first). Returns [{"id","sig"}] with >= 2
        valid distinct node signatures, or raises RuntimeError."""
        if not isinstance(binds, (bytes, bytearray)):
            raise TypeError("binds must be bytes")
        binds = bytes(binds)
        self._ensure_roster()
        got, refused = [], []
        for n in self.nodes:
            if not n.online:
                continue
            try:
                r = n.sign_receipt(binds, seq)
            except NodeUnreachable:
                refused.append(f"node{n.node_id}: unreachable")
                continue
            if r.get("sig") and self.verify_receipt(binds, [r]) == 1:
                got.append({"id": r["id"], "sig": r["sig"]})
            else:
                refused.append(f"node{n.node_id}: {r.get('refused', 'invalid signature')}")
        ok = self.verify_receipt(binds, got)
        if ok < self.QUORUM:
            raise RuntimeError(f"station receipt has {ok}/{self.QUORUM} valid node "
                               f"signatures ({'; '.join(refused)})")
        return got

    # ------------------------------------------------------- majority view
    def _state_of(self, n):
        if isinstance(n, RemoteLedgerNode):
            st = n.get_state()
            return st["rows"], st["checkpoints"], bool(st.get("online", True))
        return n.rows, n.checkpoints, n.online

    def _snapshot(self):
        """[(node, rows, checkpoints)] for every node that is online AND answers."""
        snaps = []
        for n in self.nodes:
            if not n.online:
                continue
            try:
                rows, cps, online = self._state_of(n)
            except NodeUnreachable:
                continue
            if online:
                snaps.append((n, rows, cps))
        return snaps

    def _verify_rows_cached(self, digest: str, rows) -> dict:
        v = self._verify_cache.get(digest)
        if v is None:
            v = verify_rows(rows)
            if len(self._verify_cache) > 256:
                self._verify_cache.clear()
            self._verify_cache[digest] = v
        return v

    def _merkle_of(self, digest: str, rows, up_to: int) -> str:
        key = (digest, up_to)
        r = self._merkle_cache.get(key)
        if r is None:
            r = _merkle_root([bytes.fromhex(x["h"]) for x in rows[:up_to]]).hex()
            if len(self._merkle_cache) > 1024:
                self._merkle_cache.clear()
            self._merkle_cache[key] = r
        return r

    def _majority(self, snaps=None) -> dict:
        """The chain >= QUORUM reachable nodes hold identically AND that
        verifies. {"ok", "why", "nodes", "rows", "digest", "snaps"}."""
        snaps = self._snapshot() if snaps is None else snaps
        groups = {}
        for s in snaps:
            groups.setdefault(_rows_digest(s[1]), []).append(s)
        best_d, best = max(groups.items(), key=lambda kv: len(kv[1]),
                           default=(None, []))
        base = {"ok": False, "nodes": [], "rows": [], "digest": None, "snaps": snaps}
        if len(best) < self.QUORUM:
            desc = ", ".join(f"node{n.node_id}:{len(r)} rows" for n, r, _ in snaps) or "none"
            return {**base, "why": f"no {self.QUORUM} reachable nodes hold the same chain "
                                   f"(reachable: {desc})"}
        rows = best[0][1]
        v = self._verify_rows_cached(best_d, rows)
        ids = "+".join(f"node{n.node_id}" for n, _, _ in best)
        if not v["ok"]:
            return {**base, "why": f"{ids} agree but their chain fails verification: {v['why']}"}
        return {"ok": True, "why": f"{ids} agree on {len(rows)} rows",
                "nodes": [n for n, _, _ in best], "rows": rows, "digest": best_d,
                "snaps": snaps}

    @staticmethod
    def _max_seq(rows) -> int:
        mx = 0
        for r in rows:
            s = r.get("seq", 0)
            if isinstance(s, int) and mx < s < MAX_SEQ:
                mx = s
        return mx

    def _verified_checkpoints(self, maj: dict):
        """Checkpoints (from ANY reachable node) that match the majority chain
        and carry >= 2 distinct valid node signatures. Returns
        (list, contradictions, dropped_count). A contradiction is a validly
        node-signed checkpoint the majority chain does NOT match."""
        rows, digest = maj["rows"], maj["digest"]
        keep, contra, dropped = {}, [], set()
        for _n, _r, cps in maj["snaps"]:
            for cp in cps or []:
                try:
                    c = _clean_cp(cp)
                    key = (c["up_to_seq"], c["root"])
                except Exception:
                    dropped.add(repr(cp)[:64])
                    continue
                if key in keep:
                    continue
                k = self.verify_checkpoint(c)
                matches = 1 <= c["up_to_seq"] <= len(rows) and \
                    self._merkle_of(digest, rows, c["up_to_seq"]) == c["root"]
                if k >= self.QUORUM and matches:
                    keep[key] = c
                elif k >= self.QUORUM:
                    contra.append(f"up_to={c['up_to_seq']} root={c['root'][:12]}… "
                                  f"({k} node sigs)")
                else:
                    dropped.add(key)
        return sorted(keep.values(), key=lambda c: c["up_to_seq"]), contra, len(dropped)

    @property
    def primary(self):
        """Reference replica for reads: the first node of the majority chain;
        if no majority exists, the first node that is up and answers."""
        try:
            maj = self._majority()
        except Exception:
            maj = {"ok": False}
        if maj["ok"]:
            return maj["nodes"][0]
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
        self._pinned_slots.discard(node)   # re-check its identity against the roster
        self._ensure_roster()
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
        """Station-coordinated quorum append onto the MAJORITY head.
        Returns {ack, seq, row, acked_by} (+ why when refused). A node that
        disagrees with the majority simply does not ACK."""
        with self.lock:
            ts = ts if ts is not None else time.time()
            payload_bytes = json.dumps(payload, sort_keys=True).encode()
            payload_hash = SHA256(payload_bytes).hex()
            acks, row, why = [], {}, ""
            for _attempt in range(2):  # retry once with a fresh majority view
                maj = self._majority()
                if not maj["ok"]:
                    why = f"WRITE BLOCKED: {maj['why']}"
                    continue
                # monotonic seq, never reused, never taken from a minority node
                cur = self.seq if isinstance(self.seq, int) and 0 <= self.seq < MAX_SEQ else 0
                self.seq = max(cur, self._max_seq(maj["rows"])) + 1
                seq = self.seq
                prev_h = maj["rows"][-1]["h"] if maj["rows"] else "00" * 32
                row = {"seq": seq, "ts": ts, "prev_h": prev_h,
                       "payload_hash": payload_hash, "type": rtype,
                       "payload": payload_bytes.decode()}
                row["h"] = row_hash(seq, ts, prev_h, payload_hash, rtype)
                acks = []
                for n in self.nodes:
                    try:
                        if n.replicate(row):
                            acks.append(n.node_id)
                    except NodeUnreachable:
                        continue  # dead replica: quorum math, not an error
                if len(acks) >= self.QUORUM:
                    return {"ack": True, "seq": seq, "row": row, "acked_by": acks}
                why = f"only {len(acks)}/{self.QUORUM} ACKs"
            return {"ack": False, "seq": row.get("seq", self.seq), "row": row,
                    "acked_by": acks, "why": why}

    # ------------------------------------------------------- checkpoints
    def _seal(self) -> dict:
        """Node-signed checkpoint over the majority chain, stored on every
        node whose chain matches. Raises RuntimeError if < 2 nodes sign."""
        with self.lock:
            maj = self._majority()
            if not maj["ok"]:
                raise RuntimeError(f"cannot checkpoint: {maj['why']}")
            up_to = len(maj["rows"])
            if up_to == 0:
                raise RuntimeError("no rows to cover")
            root = self._merkle_of(maj["digest"], maj["rows"], up_to)
            self._ensure_roster()
            sigs, refused = [], []
            for n, _rows, _cps in maj["snaps"]:
                try:
                    r = n.sign_checkpoint(root, up_to)
                except NodeUnreachable:
                    continue
                if r.get("sig"):
                    sigs.append({"id": r["id"], "sig": r["sig"]})
                else:
                    refused.append(f"node{n.node_id}: {r.get('refused')}")
            cp = {"root": root, "up_to_seq": up_to, "sigs": sigs}
            ok = self.verify_checkpoint(cp)
            if ok < self.QUORUM:
                raise RuntimeError(f"checkpoint got {ok}/{self.QUORUM} valid node "
                                   f"signatures — not sealed ({'; '.join(refused)})")
            for n, _rows, _cps in maj["snaps"]:
                try:
                    n.add_checkpoint(cp)
                except NodeUnreachable:
                    pass  # dead replica misses this checkpoint; heal covers it
            return cp

    def checkpoint(self) -> dict:
        """Seal a 2-of-3 node-signed checkpoint. Returns {root, up_to_seq, sigs}."""
        return self._seal()

    def auto_checkpoint(self) -> dict:
        """Seal a fresh 2-of-3 checkpoint over the current majority chain (the
        tracer calls this when the newest attestation predates checkpoint
        coverage). Never raises."""
        try:
            cp = self._seal()
        except RuntimeError as e:
            return {"ok": False, "why": str(e)}
        return {"ok": True, "why": f"checkpoint sealed: up_to={cp['up_to_seq']} rows, "
                                   f"root={cp['root'][:12]}…, "
                                   f"{self.verify_checkpoint(cp)} node sigs (2-of-3)"}

    def latest_checkpoint_covering(self, seq: int):
        """Newest checkpoint that matches the majority chain, carries >= 2
        valid node signatures, and covers the row with this `seq`."""
        maj = self._majority()
        if not maj["ok"]:
            return None
        cps, _contra, _dropped = self._verified_checkpoints(maj)
        if not cps:
            return None
        best = dict(cps[-1])
        best["sigs_ok"] = self.verify_checkpoint(best)
        idx = next((i for i, r in enumerate(maj["rows"]) if r.get("seq") == seq), None)
        if idx is not None and best["up_to_seq"] > idx:
            return best
        return None

    # ------------------------------------------------------- verification
    def _node_report(self, rows, cps) -> dict:
        v = verify_rows(rows)
        if not v["ok"]:
            return v
        for cp in cps or []:
            if not isinstance(cp, dict):
                return {"ok": False, "why": "malformed checkpoint record"}
            try:
                up_to = int(cp["up_to_seq"])
                root_ok = 1 <= up_to <= len(rows) and _merkle_root(
                    [bytes.fromhex(r["h"]) for r in rows[:up_to]]).hex() == cp["root"]
            except Exception:
                up_to, root_ok = cp.get("up_to_seq"), False
            if not root_ok:
                return {"ok": False, "why": f"merkle mismatch at checkpoint covering {up_to} rows"}
            if not cp.get("sigs"):
                return {"ok": False, "why": f"checkpoint up_to={up_to} has no node signatures"}
            k = self.verify_checkpoint(cp)
            if k < self.QUORUM:
                return {"ok": False, "why": f"checkpoint up_to={up_to} node sigs "
                                            f"{k}/{self.QUORUM} → REJECTED"}
        return {"ok": True, "why": f"chain + {len(cps or [])} checkpoints OK ({len(rows)} rows)"}

    @staticmethod
    def _compare(rows, mrows) -> tuple:
        """('same'|'lagging'|'diverged', detail) of rows vs the majority rows."""
        if rows == mrows:
            return "same", ""
        n = min(len(rows), len(mrows))
        first = next((i for i in range(n) if rows[i] != mrows[i]), n)
        if first == len(rows) and len(rows) < len(mrows):
            return "lagging", f"lags the majority by {len(mrows) - len(rows)} rows"
        if first == len(mrows):
            return "diverged", f"holds {len(rows) - len(mrows)} rows the majority does not"
        return "diverged", f"first differs at row {first}"

    def _classify(self):
        """(snaps, majority, {slot: (state, detail)})."""
        snaps = self._snapshot()
        maj = self._majority(snaps)
        cls = {}
        if maj["ok"]:
            in_maj = {n.node_id for n in maj["nodes"]}
            for n, rows, _cps in snaps:
                cls[n.node_id] = ("same", "") if n.node_id in in_maj else \
                    self._compare(rows, maj["rows"])
        return snaps, maj, cls

    def verify_all(self) -> dict:
        self._ensure_roster()
        out = {}
        snaps, maj, cls = self._classify()
        by_slot = {n.node_id: (rows, cps) for n, rows, cps in snaps}
        for n in self.nodes:
            name = f"node{n.node_id}"
            if not n.online:
                out[name] = {"ok": None, "why": "OFFLINE"}
                continue
            if n.node_id not in by_slot:
                out[name] = {"ok": False,
                             "why": f"node{n.node_id} process UNREACHABLE (killed?) — "
                                    "restart it, then heal"}
                continue
            rows, cps = by_slot[n.node_id]
            out[name] = self._node_report(rows, cps)
        reasons, bad = [], []
        if snaps and not maj["ok"]:
            out["divergence"] = {"ok": False, "why": f"NO MAJORITY — {maj['why']}",
                                 "nodes": [n.node_id for n, _, _ in snaps]}
        elif maj["ok"]:
            ids = "+".join(f"node{n.node_id}" for n in maj["nodes"])
            for slot, (state, detail) in sorted(cls.items()):
                if state == "same":
                    continue
                bad.append(slot)
                if state == "lagging":
                    reasons.append(f"node{slot} {detail} (heal to catch up)")
                else:
                    reasons.append(f"node{slot} diverges from the majority ({ids}): {detail}")
                    out[f"node{slot}"] = {"ok": False,
                                          "why": f"DIVERGED from the majority chain held by "
                                                 f"{ids}: {detail} — heal it"}
            if reasons:
                out["divergence"] = {"ok": False, "why": "; ".join(reasons), "nodes": bad}
        if self.identity_alerts:
            out["identity"] = {"ok": False,
                               "why": "; ".join(self.identity_alerts[k]
                                                for k in sorted(self.identity_alerts))}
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
        i = max(0, min(i, len(rows) - 1))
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
        i = max(0, min(i, len(rows) - 1))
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
        i = max(0, min(i, nrows - 2))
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

    def attack_rewrite_history(self, node: int, i: int = 1) -> dict:
        """Evil admin rewrites node's history from row i onward with every
        hash recomputed (a self-consistent forged chain) and strips its
        checkpoints — the node passes its OWN self-check. Only the majority
        comparison can catch it."""
        try:
            rows = json.loads(json.dumps(self.nodes[node].rows))
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        if len(rows) < 2:
            return {"ok": False, "why": "need ≥2 rows to rewrite — publish something first"}
        i = max(0, min(i, len(rows) - 1))
        prev = rows[i - 1]["h"] if i else "00" * 32
        for j in range(i, len(rows)):
            r = rows[j]
            if j == i:
                p = json.loads(r["payload"])
                p["rewritten"] = True
                r["payload"] = json.dumps(p, sort_keys=True)
                r["payload_hash"] = SHA256(r["payload"].encode()).hex()
            r["prev_h"] = prev
            r["h"] = row_hash(r["seq"], r["ts"], prev, r["payload_hash"], r["type"])
            prev = r["h"]
        try:
            self.nodes[node].set_state(rows, [])
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def attack_rogue_row(self, node: int) -> dict:
        """Evil admin appends one validly-hashed forged row to ONE node only."""
        try:
            rows = json.loads(json.dumps(self.nodes[node].rows))
            cps = self.nodes[node].checkpoints
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        seq = self._max_seq(rows) + 1
        payload = json.dumps({"forged": True, "by": "rogue admin"}, sort_keys=True)
        prev = rows[-1]["h"] if rows else "00" * 32
        r = {"seq": seq, "ts": time.time(), "prev_h": prev,
             "payload_hash": SHA256(payload.encode()).hex(), "type": "attest",
             "payload": payload}
        r["h"] = row_hash(seq, r["ts"], prev, r["payload_hash"], r["type"])
        try:
            self.nodes[node].set_state(rows + [r], cps)
        except NodeUnreachable:
            return {"ok": False, "why": f"node{node} process UNREACHABLE"}
        return self._detection(node)

    def _steal_node_key(self, i: int):
        """Attack sim: read node i's identity file as a thief with disk access."""
        try:
            with open(os.path.join(self._node_dir(i), "identity.json")) as f:
                d = json.load(f)
            return d["id"], _unb64(d["sk"])  # stolen node identity (attack sim; file is 0600)
        except Exception:
            return None

    def attack_forged_checkpoint(self) -> dict:
        """One stolen NODE key + one rogue signature over a forged root must
        be REJECTED (1 of 2); the stolen signature duplicated is still 1 of 2;
        an unknown signer id counts zero."""
        try:
            rows = self.primary.rows
        except NodeUnreachable:
            return {"ok": False, "why": "all nodes unreachable — nothing to forge against"}
        up_to = max(1, len(rows))
        real = _merkle_root([bytes.fromhex(r["h"]) for r in rows[:up_to]])
        forged_root = SHA3(b"forged-history|" + real).hex()
        stolen = self._steal_node_key(0)
        if stolen is None:
            return {"ok": False, "why": "could not read node0 identity to simulate the theft"}
        sid, spriv = stolen
        msg = checkpoint_message(forged_root, up_to)
        stolen_sig = {"id": sid, "sig": _b64(ML_DSA_65.sign(spriv, msg))}
        _rpk, rsk = ML_DSA_65.keygen()
        rogue_sig = _b64(ML_DSA_65.sign(rsk, msg))
        victim_id = next((k for k, v in self._roster.items() if v.get("slot") == 1), "NODE-1")
        cases = {
            "stolen + rogue key under a real node id":
                [stolen_sig, {"id": victim_id, "sig": rogue_sig}],
            "stolen signature duplicated": [stolen_sig, dict(stolen_sig)],
            "stolen + unknown signer id": [stolen_sig, {"id": "NODE-ROGUE", "sig": rogue_sig}],
        }
        counts = {k: self.verify_checkpoint({"root": forged_root, "up_to_seq": up_to,
                                             "sigs": v})
                  for k, v in cases.items()}
        ok = all(c < self.QUORUM for c in counts.values())
        detail = "; ".join(f"{k} → {c} of {self.QUORUM} valid" for k, c in counts.items())
        return {"ok": ok, "counts": counts,
                "why": f"forged checkpoint with 1 stolen node key ({sid}): {detail} → "
                       f"{'REJECTED' if ok else 'ACCEPTED (?!)'}"}

    def _detection(self, node: int) -> dict:
        try:
            res = self.nodes[node].verify()
        except NodeUnreachable:
            res = {"ok": False, "why": f"node{node} process UNREACHABLE"}
        cross = self.verify_all()
        div = cross.get("divergence", {})
        flagged = node in (div.get("nodes") or []) or \
            cross.get(f"node{node}", {}).get("ok") is False
        detected = not res["ok"] or flagged or "divergence" in cross
        why = res["why"] if not res["ok"] else div.get(
            "why", cross.get(f"node{node}", {}).get("why", "no divergence found"))
        return {"ok": detected, "why": f"tamper on node{node} → {why}"}

    def heal(self, node: int) -> dict:
        """Majority recovery: rebuild `node` from the chain that >= 2 reachable
        nodes hold identically and that verifies, plus only those checkpoints
        that match it with >= 2 valid node signatures. Refuses (honestly) when
        no majority exists or a validly signed checkpoint contradicts it."""
        with self.lock:
            self._ensure_roster()
            maj = self._majority()
            if not maj["ok"]:
                return {"ok": False, "why": f"heal of node{node} REFUSED — {maj['why']}; "
                                            "no majority to rebuild from, investigate manually"}
            cps, contra, dropped = self._verified_checkpoints(maj)
            if contra:
                return {"ok": False, "why": f"heal of node{node} REFUSED — node-signed "
                                            f"checkpoint(s) contradict the majority chain: "
                                            f"{'; '.join(contra)}"}
            victim = self.nodes[node]
            ids = "+".join(f"node{n.node_id}" for n in maj["nodes"])
            try:
                victim.set_state(json.loads(json.dumps(maj["rows"])),
                                 json.loads(json.dumps(cps)))
                res = victim.verify()
                same = _rows_digest(victim.rows) == maj["digest"]
            except NodeUnreachable:
                return {"ok": False, "why": f"node{node} process UNREACHABLE — restart it first"}
            note = f", dropped {dropped} unverifiable checkpoint(s)" if dropped else ""
            return {"ok": bool(res["ok"] and same),
                    "why": f"node{node} rebuilt from the majority ({ids}: "
                           f"{len(maj['rows'])} rows, {len(cps)} node-signed checkpoints"
                           f"{note}): {res['why']}"}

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
            rows = self.primary.rows
        except NodeUnreachable:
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
        """Cluster health view for the dashboard: per-node state, identity,
        majority membership, quorum, chain + checkpoint validity, latest seq."""
        self._ensure_roster()
        snaps, maj, cls = self._classify()
        by_slot = {n.node_id: (rows, cps) for n, rows, cps in snaps}
        slot_ids = {v.get("slot"): k for k, v in self._roster.items()}
        per = {}
        for n in self.nodes:
            if n.node_id in by_slot:
                rows, cps = by_slot[n.node_id]
                v = self._node_report(rows, cps)
                nrows, ncps = len(rows), len(cps)
            else:
                v = {"ok": None, "why": "OFFLINE"} if not n.online else \
                    {"ok": False, "why": "process UNREACHABLE"}
                nrows, ncps = "?", "?"
            state = cls.get(n.node_id, (None, ""))
            entry = {"online": n.online, "rows": nrows, "checkpoints": ncps,
                     "chain_ok": v.get("ok"), "why": v.get("why"),
                     "node_id": slot_ids.get(n.node_id, f"NODE-{n.node_id}?"),
                     "identity_ok": n.node_id not in self.identity_alerts,
                     "majority": state[0]}
            pk = self._roster.get(entry["node_id"], {}).get("pk")
            if pk:
                entry["node_key"] = pk[:16] + "…"
            if state[0] in ("lagging", "diverged"):
                entry["why"] = f"{state[0].upper()}: {state[1]}"
                if state[0] == "diverged":
                    entry["chain_ok"] = False
            if n.node_id in self.identity_alerts:
                entry["identity_alert"] = self.identity_alerts[n.node_id]
            per[f"node{n.node_id}"] = entry
        online_n = len(snaps)
        quorum_ok = online_n >= self.QUORUM and maj["ok"]
        cp_ok = maj["ok"]
        if maj["ok"]:
            union = [cp for _n, _r, cs in maj["snaps"]
                     if _n in maj["nodes"] for cp in cs or []]
            for cp in union:
                try:
                    up_to = int(cp["up_to_seq"])
                    matches = 1 <= up_to <= len(maj["rows"]) and \
                        self._merkle_of(maj["digest"], maj["rows"], up_to) == cp["root"]
                except Exception:
                    matches = False
                if not matches or self.verify_checkpoint(cp) < self.QUORUM:
                    cp_ok = False
        return {"nodes": per, "online": online_n, "quorum_needed": self.QUORUM,
                "quorum_ok": quorum_ok,
                "write_state": "AVAILABLE" if quorum_ok else "WRITE BLOCKED",
                "write_block_reason": None if quorum_ok else maj["why"],
                "majority": [n.node_id for n in maj["nodes"]],
                "diverged": sorted(k for k, (s, _d) in cls.items() if s != "same"),
                "latest_seq": self.seq,
                "checkpoint_sigs_ok": cp_ok,
                "roster": self.node_roster()}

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
        vcps = self.nodes[victim].checkpoints
        cps_ok = all(self.verify_checkpoint(cp) >= self.QUORUM for cp in vcps)
        steps.append({"step": "verify Merkle checkpoint node signatures", "ok": bool(cps_ok),
                      "detail": f"{len(vcps)} checkpoints, 2-of-3 node sigs"})
        hv = self.health()
        steps.append({"step": "node rejoins — cluster healthy",
                      "ok": hv["quorum_ok"] and hv["checkpoint_sigs_ok"],
                      "detail": f"{hv['online']}/3 online · {hv['write_state']}"})
        ok = all(s.get("ok", s.get("detected", False)) for s in steps)
        return {"ok": ok, "steps": steps}

    def export_checkpoint(self) -> dict:
        """Item 19 — externalized checkpoint file: sequence, merkle root,
        previous checkpoint hash, timestamp, node signatures + the pinned node
        public keys. An external verifier checks ledger DB + this file without
        trusting the DB alone."""
        ref = self.primary
        prev_h = "00" * 32
        try:
            ref_cps = ref.checkpoints
        except NodeUnreachable:
            ref_cps = []
        if ref_cps:
            last = ref_cps[-1]
            prev_h = hashlib.sha3_256(
                (str(last.get('up_to_seq')) + last.get('root')).encode()).hexdigest()
        cp = self._seal()
        up_to, root = cp["up_to_seq"], cp["root"]
        signers = {s["id"] for s in cp["sigs"]}
        export = {
            "type": "traceseal_checkpoint",
            "sequence": up_to,
            "merkle_root": root,
            "previous_checkpoint_hash": prev_h,
            "timestamp": time.time(),
            "authority_signatures": cp["sigs"],   # legacy key name (same node sigs)
            "node_signatures": cp["sigs"],
            "signature_scheme": "ML-DSA-65 over 'TraceSeal/ledger-checkpoint/v2\\0' "
                                "|| root(32) || u64le(up_to_seq)",
            "node_public_keys": {k: v["pk"] for k, v in self._roster.items() if k in signers},
            "chain_length": up_to,
        }
        out_dir = os.path.join(os.path.dirname(self.dirpath), "checkpoints")
        os.makedirs(out_dir, exist_ok=True)
        out = os.path.join(out_dir, f"checkpoint_{up_to:06d}.json")
        with open(out, "w") as f:
            json.dump(export, f, indent=2)
        # also record on the ledger that an externalization happened
        self.append("checkpoint_export", {"sequence": up_to, "root": root[:16] + "…",
                                          "file": os.path.basename(out)})
        return export
