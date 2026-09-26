"""TraceSeal ledger node process — one independent OS process per replica.

Run:
    python app/core/node_server.py --node 0 --dir storage/ledger --port 8031

Serves its LedgerNode over loopback-only HTTP (127.0.0.1 — air-gap safe:
no external interface ever binds). The quorum client is LedgerNetwork in
distributed mode (RemoteLedgerNode proxy). Kill -9 this process and the
other two keep quorum; restart it and it reloads its disk store, then the
network heals it from the healthy majority.

Single endpoint: POST /op  {"op": <name>, ...params}  → {"ok":..., ...}
Ops: ping, replicate, verify, merkle_root, last_hash, get_state, set_state,
     append_checkpoint, tamper_delete, tamper_edit, tamper_reorder,
     tamper_truncate.
"""
import argparse
import base64
import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dilithium_py.ml_dsa import ML_DSA_65

from app.core.ledger import LedgerNode

NODE = None
NODE_ID_KEYS = None  # (id, pk, sk): this node's independent identity key material


def _identity(dirpath: str, node_id: int):
    """Per-node ML-DSA identity keypair (§31): separate key files per node,
    generated once, 0600. Production: separate machines/HSMs."""
    os.makedirs(dirpath, exist_ok=True)
    ipath = os.path.join(dirpath, "identity.json")
    if os.path.exists(ipath):
        d = json.load(open(ipath))
        return d["id"], base64.b64decode(d["pk"]), base64.b64decode(d["sk"])
    pk, sk = ML_DSA_65.keygen()
    with open(ipath, "w") as f:
        json.dump({"id": f"NODE-{node_id}", "pk": base64.b64encode(pk).decode(),
                   "sk": base64.b64encode(sk).decode()}, f)
    try:
        os.chmod(ipath, 0o600)
    except Exception:
        pass
    return f"NODE-{node_id}", pk, sk


class Handler(BaseHTTPRequestHandler):
    server_version = "TraceSealNode/1.0"

    def log_message(self, *a):  # quiet: ledger chatter, not stdout spam
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/health", "/api/health"):
            self._send({"ok": True, "node": NODE.node_id,
                        "rows": len(NODE.rows)})
        else:
            self._send({"error": "use POST /op"}, 404)

    def do_POST(self):
        if self.path != "/op":
            return self._send({"error": "use POST /op"}, 404)
        try:
            req = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        except Exception as e:
            return self._send({"ok": False, "why": f"bad json: {e}"}, 400)
        op = req.get("op")
        try:
            if op == "ping":
                return self._send({"ok": True, "node": NODE.node_id,
                                   "rows": len(NODE.rows)})
            if op == "identity":
                nid, pk, _sk = NODE_ID_KEYS
                return self._send({"ok": True, "id": nid,
                                   "pk": base64.b64encode(pk).decode()})
            if op == "vote_checkpoint":
                # the node's own countersignature over a checkpoint it stores:
                # independent node identity visibly backing the checkpoint.
                nid, _pk, sk = NODE_ID_KEYS
                msg = bytes.fromhex(req["root"]) + int(req["up_to"]).to_bytes(8, "little")
                return self._send({"ok": True, "id": nid,
                                   "sig": base64.b64encode(
                                       ML_DSA_65.sign(sk, msg)).decode()})
            if op == "replicate":
                return self._send({"ok": True,
                                   "accepted": NODE.replicate(req["row"])})
            if op == "verify":
                return self._send({"ok": True, "result": NODE.verify()})
            if op == "merkle_root":
                return self._send({"ok": True,
                                   "root": NODE.merkle_root(req["up_to"])})
            if op == "last_hash":
                return self._send({"ok": True, "hash": NODE.last_hash()})
            if op == "get_state":
                return self._send({"ok": True, "rows": NODE.rows,
                                   "checkpoints": NODE.checkpoints,
                                   "online": NODE.online})
            if op == "set_state":
                NODE.rows = req["rows"]
                NODE.checkpoints = req.get("checkpoints", [])
                NODE._persist()
                return self._send({"ok": True, "result": NODE.verify()})
            if op == "append_checkpoint":
                NODE.checkpoints.append(req["cp"])
                NODE._persist()
                return self._send({"ok": True,
                                   "checkpoints": len(NODE.checkpoints)})
            if op == "set_online":
                NODE.online = bool(req["online"])
                return self._send({"ok": True, "online": NODE.online})
            if op == "tamper_delete":
                NODE.tamper_delete(req["i"])
                return self._send({"ok": True})
            if op == "tamper_edit":
                NODE.tamper_edit(req["i"])
                return self._send({"ok": True})
            if op == "tamper_reorder":
                NODE.tamper_reorder(req["i"])
                return self._send({"ok": True})
            if op == "tamper_truncate":
                NODE.tamper_truncate_tail()
                return self._send({"ok": True})
            return self._send({"ok": False, "why": f"unknown op {op!r}"}, 400)
        except (IndexError, KeyError) as e:
            return self._send({"ok": False, "why": f"bad row index: {e}"}, 400)
        except Exception as e:  # never leak a traceback over the wire
            return self._send({"ok": False, "why": f"{type(e).__name__}"}, 500)


def main():
    global NODE, NODE_ID_KEYS
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", type=int, required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--port", type=int, required=True)
    args = ap.parse_args()
    os.makedirs(args.dir, exist_ok=True)
    NODE = LedgerNode(args.node, args.dir, fname="node.json")
    NODE_ID_KEYS = _identity(args.dir, args.node)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"node{args.node} live on 127.0.0.1:{args.port} "
          f"({len(NODE.rows)} rows)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
