"""TraceSeal ledger node process — one independent OS process per replica.

Run:
    python app/core/node_server.py --node 0 --dir storage/ledger/node-a --port 8031 \
        [--secret-file storage/ledger/cluster.secret]

Serves its LedgerNode over loopback-only HTTP (127.0.0.1 — air-gap safe:
no external interface ever binds). The quorum client is LedgerNetwork in
distributed mode (RemoteLedgerNode proxy). Kill -9 this process and the
other two keep quorum; restart it and it reloads its disk store, then the
network heals it from the healthy majority.

Every POST /op must be authenticated (HMAC-SHA256 under the per-cluster
secret, see ledger.rpc_mac): headers X-TS-Time (unix ms, within 30 s and not
before this process started), X-TS-Nonce (single use), X-TS-Auth. Requests
that are unauthenticated, stale or replayed get 401. Every authenticated
response carries X-TS-Resp so the client can tell this process from an
impostor on the same port.

Single endpoint: POST /op  {"op": <name>, ...params}  → {"ok":..., ...}
Ops: ping, identity, sign_checkpoint, sign_receipt, replicate, verify,
     merkle_root, last_hash, get_state, set_state, add_checkpoint,
     set_online, tamper_delete, tamper_edit, tamper_reorder, tamper_truncate.
"""
import argparse
import base64
import hmac
import json
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.core.ledger import (RPC_WINDOW_MS, LedgerNode, rpc_mac,
                             rpc_resp_mac)

NODE = None
SECRET = None
START_MS = 0
NODE_LOCK = threading.Lock()      # one op at a time against the node state
NONCES = {}                       # nonce -> t_ms, pruned past the window
NONCE_LOCK = threading.Lock()
MAX_BODY = 64 * 1024 * 1024
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")


def _load_secret(path: str) -> bytes:
    with open(path, "rb") as f:
        key = bytes.fromhex(f.read().strip().decode())
    if len(key) < 32:
        raise SystemExit("cluster secret too short — refusing to start")
    return key


def check_auth(headers, body: bytes):
    """(ok, why, nonce). MAC first, then freshness, then single-use nonce."""
    t_raw = headers.get("X-TS-Time", "")
    nonce = headers.get("X-TS-Nonce", "")
    mac = headers.get("X-TS-Auth", "")
    if not (t_raw and nonce and mac):
        return False, "unauthenticated: missing X-TS-Time/X-TS-Nonce/X-TS-Auth", None
    if not _NONCE_RE.match(nonce):
        return False, "unauthenticated: malformed nonce", None
    try:
        t_ms = int(t_raw)
    except ValueError:
        return False, "unauthenticated: malformed timestamp", None
    expect = rpc_mac(SECRET, NODE.node_id, t_ms, nonce, body)
    if not hmac.compare_digest(expect, mac):
        return False, "unauthenticated: bad MAC", None
    now = int(time.time() * 1000)
    if abs(now - t_ms) > RPC_WINDOW_MS or t_ms < START_MS:
        return False, "stale request (timestamp outside window)", None
    with NONCE_LOCK:
        for k in [k for k, v in NONCES.items() if v < now - 2 * RPC_WINDOW_MS]:
            del NONCES[k]
        if nonce in NONCES:
            return False, "replayed request (nonce already used)", None
        NONCES[nonce] = t_ms
    return True, "", nonce


class Handler(BaseHTTPRequestHandler):
    server_version = "TraceSealNode/2.0"

    def log_message(self, *a):  # quiet: ledger chatter, not stdout spam
        pass

    def _send(self, obj, code=200, nonce=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if nonce is not None:
            self.send_header("X-TS-Resp", rpc_resp_mac(SECRET, nonce, body))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/health", "/api/health"):
            self._send({"ok": True, "node": NODE.node_id})
        else:
            self._send({"error": "use POST /op"}, 404)

    def do_POST(self):
        if self.path != "/op":
            return self._send({"error": "use POST /op"}, 404)
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return self._send({"ok": False, "why": "bad Content-Length"}, 400)
        raw = self.rfile.read(length) if length else b""
        ok, why, nonce = check_auth(self.headers, raw)
        if not ok:
            return self._send({"ok": False, "why": why}, 401)
        try:
            req = json.loads(raw or b"{}")
        except Exception as e:
            return self._send({"ok": False, "why": f"bad json: {type(e).__name__}"}, 400, nonce)
        with NODE_LOCK:
            code, res = self._dispatch(req)
        return self._send(res, code, nonce)

    def _dispatch(self, req):
        op = req.get("op")
        try:
            if op == "ping":
                return 200, {"ok": True, "node": NODE.node_id, "rows": len(NODE.rows)}
            if op == "identity":
                return 200, {"ok": True, **NODE.identity()}
            if op == "sign_checkpoint":
                # the node recomputes the Merkle root over ITS OWN chain and
                # signs only if it matches — never an arbitrary root.
                return 200, {"ok": True, **NODE.sign_checkpoint(req["root"], req["up_to"])}
            if op == "sign_receipt":
                binds = base64.b64decode(req["binds"], validate=True)
                return 200, {"ok": True, **NODE.sign_receipt(binds, int(req["seq"]))}
            if op == "replicate":
                return 200, {"ok": True, "accepted": NODE.replicate(req["row"])}
            if op == "verify":
                return 200, {"ok": True, "result": NODE.verify()}
            if op == "merkle_root":
                return 200, {"ok": True, "root": NODE.merkle_root(int(req["up_to"]))}
            if op == "last_hash":
                return 200, {"ok": True, "hash": NODE.last_hash()}
            if op == "get_state":
                return 200, {"ok": True, **NODE.get_state()}
            if op == "set_state":
                return 200, {"ok": True, "result": NODE.set_state(
                    req["rows"], req.get("checkpoints", []))}
            if op in ("add_checkpoint", "append_checkpoint"):
                acc = NODE.add_checkpoint(req["cp"])
                return 200, {"ok": True, "accepted": acc,
                             "checkpoints": len(NODE.checkpoints)}
            if op == "set_online":
                NODE.online = bool(req["online"])
                return 200, {"ok": True, "online": NODE.online}
            if op == "tamper_delete":
                NODE.tamper_delete(req["i"])
                return 200, {"ok": True}
            if op == "tamper_edit":
                NODE.tamper_edit(req["i"])
                return 200, {"ok": True}
            if op == "tamper_reorder":
                NODE.tamper_reorder(req["i"])
                return 200, {"ok": True}
            if op == "tamper_truncate":
                NODE.tamper_truncate_tail()
                return 200, {"ok": True}
            return 400, {"ok": False, "why": f"unknown op {op!r}"}
        except (IndexError, KeyError) as e:
            return 400, {"ok": False, "why": f"bad request: {type(e).__name__}"}
        except Exception as e:  # never leak a traceback over the wire
            return 500, {"ok": False, "why": f"{type(e).__name__}"}


def main():
    global NODE, SECRET, START_MS
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", type=int, required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--secret-file", default=None,
                    help="cluster RPC secret (default: <dir>/../cluster.secret)")
    args = ap.parse_args()
    os.makedirs(args.dir, exist_ok=True)
    spath = args.secret_file or os.path.join(
        os.path.dirname(os.path.abspath(args.dir)), "cluster.secret")
    if not os.path.exists(spath):
        # fail closed: an unauthenticated node must never serve
        raise SystemExit(f"cluster secret {spath} missing — refusing to start")
    SECRET = _load_secret(spath)
    NODE = LedgerNode(args.node, args.dir, fname="node.json", identity_dir=args.dir)
    START_MS = int(time.time() * 1000)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"node{args.node} live on 127.0.0.1:{args.port} "
          f"({len(NODE.rows)} rows)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
