"""test_ledger_rpc_auth.py — node_server RPC authentication + node-side
checkpoint verification over real OS processes (ports 8041-8043, like
test_distributed.py)."""
import hashlib
import json
import os
import struct
import time
import urllib.error
import urllib.request

import pytest

from app.core import ledger as L
from app.core.ledger import LedgerNetwork

PORTS = [8041, 8042, 8043]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def dnet(tmp_path):
    net = LedgerNetwork(None, os.path.join(str(tmp_path), "ledger"),
                        distributed={"ports": PORTS, "spawn": True, "root": ROOT})
    yield net
    net.close()


def _post(port, body: bytes, headers=None):
    """Raw POST /op; returns (status, json)."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/op", data=body,
                                 headers=headers or {"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def _fill(net, n=3):
    for i in range(n):
        assert net.append("test", {"i": i})["ack"]


def test_unauthenticated_mutation_rejected(dnet):
    _fill(dnet)
    body = json.dumps({"op": "set_state", "rows": [], "checkpoints": []}).encode()
    code, res = _post(PORTS[0], body)
    assert code == 401 and "unauthenticated" in res["why"]
    # a MAC under the wrong secret is rejected too
    t, nonce = int(time.time() * 1000), os.urandom(16).hex()
    hdr = {"Content-Type": "application/json", "X-TS-Time": str(t), "X-TS-Nonce": nonce,
           "X-TS-Auth": L.rpc_mac(b"\x00" * 32, 0, t, nonce, body)}
    code, res = _post(PORTS[0], body, hdr)
    assert code == 401 and "bad MAC" in res["why"]
    assert len(dnet.nodes[0].rows) == 3                # store untouched


def test_replayed_request_rejected(dnet):
    _fill(dnet)
    body, hdr = dnet.nodes[0].signed_request("tamper_truncate")
    code, _ = _post(PORTS[0], body, hdr)
    assert code == 200
    code, res = _post(PORTS[0], body, hdr)             # captured and replayed
    assert code == 401 and "replayed" in res["why"]
    assert len(dnet.nodes[0].rows) == 2                # truncated once, not twice
    assert dnet.heal(0)["ok"]


def test_stale_and_cross_node_requests_rejected(dnet):
    secret = dnet.nodes[0].secret
    body = json.dumps({"op": "ping"}).encode()
    t, nonce = int(time.time() * 1000) - 120_000, os.urandom(16).hex()
    hdr = {"Content-Type": "application/json", "X-TS-Time": str(t), "X-TS-Nonce": nonce,
           "X-TS-Auth": L.rpc_mac(secret, 0, t, nonce, body)}
    code, res = _post(PORTS[0], body, hdr)
    assert code == 401 and "stale" in res["why"]
    # a request signed for node0 is not valid at node1
    body, hdr = dnet.nodes[0].signed_request("ping")
    code, res = _post(PORTS[1], body, hdr)
    assert code == 401


def test_remote_node_signs_only_its_own_root(dnet):
    _fill(dnet)
    n = dnet.nodes[0]
    bad = n.sign_checkpoint("ab" * 32, 3)
    assert "sig" not in bad and "root mismatch" in bad["refused"]
    good = n.sign_checkpoint(n.merkle_root(3), 3)
    cp = {"root": n.merkle_root(3), "up_to_seq": 3, "sigs": [good]}
    assert dnet.verify_checkpoint(cp) == 1
    assert dnet.verify_checkpoint(dnet.checkpoint()) == 3
    assert dnet.health()["checkpoint_sigs_ok"]


def test_distributed_rogue_node_and_receipt(dnet):
    doc_hash = hashlib.sha256(b"doc").digest()
    sid, commit = os.urandom(16), hashlib.sha256(b"c").digest()
    dnet.append("publish", {"doc_id": "D1", "doc_hash": doc_hash.hex()})
    res = dnet.append("attest", {"doc_id": "D1", "session_id": sid.hex(),
                                 "pn_commit": commit.hex()})
    binds = struct.pack("<32s16s32sQQ", doc_hash, sid, commit,
                        int(res["row"]["ts"] * 1000), res["seq"])
    sigs = dnet.station_receipt(binds, res["seq"])
    assert dnet.verify_receipt(binds, sigs) == 3
    # one rogue node with an extra row: writes still ACK from the honest pair
    assert dnet.attack_rogue_row(0)["ok"]
    a = dnet.append("test", {"after": "rogue"})
    assert a["ack"] and sorted(a["acked_by"]) == [1, 2]
    assert dnet.verify_all()["node0"]["ok"] is False
    assert dnet.heal(0)["ok"]
    assert dnet.nodes[0].rows == dnet.nodes[1].rows
