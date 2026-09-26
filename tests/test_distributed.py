"""test_distributed.py — 3 separate OS processes, live kill, quorum, heal (item 5/26).

Each node is a node_server.py subprocess over loopback RPC. The test:
append → verify → SIGKILL node1 → append still ACKed (2/3 quorum) →
unreachable reported honestly → restart + heal → all 3 verify OK.
"""
import os

import pytest

from app.core.crypto import Authority
from app.core.ledger import LedgerNetwork, NodeUnreachable

PORTS = [8041, 8042, 8043]


@pytest.fixture
def dnet(tmp_path):
    import os
    net = LedgerNetwork(Authority(), os.path.join(str(tmp_path), "ledger"),
                        distributed={"ports": PORTS, "spawn": True,
                                     "root": os.path.dirname(os.path.dirname(os.path.abspath(__file__)))})
    yield net
    net.close()


def test_spawn_and_quorum_append(dnet):
    for i in range(3):
        assert dnet.append("test", {"i": i})["ack"]
    v = dnet.verify_all()
    assert all(v[f"node{i}"]["ok"] for i in range(3))


def test_live_kill_keeps_quorum(dnet):
    for i in range(3):
        dnet.append("test", {"i": i})
    r = dnet.kill_node(1)
    assert r["ok"] and "KILLED" in r["why"]
    a = dnet.append("test", {"after": "kill"})
    assert a["ack"] and sorted(a["acked_by"]) == [0, 2]
    v = dnet.verify_all()
    assert v["node1"]["ok"] is False and "UNREACHABLE" in v["node1"]["why"]
    assert v["node0"]["ok"] and v["node2"]["ok"]


def test_restart_and_heal(dnet):
    for i in range(3):
        dnet.append("test", {"i": i})
    dnet.kill_node(1)
    dnet.append("test", {"after": "kill"})
    r = dnet.restart_node(1)
    assert r["ok"], r["why"]
    v = dnet.verify_all()
    assert all(v[f"node{i}"]["ok"] for i in range(3))
    assert len(dnet.nodes[1].rows) == len(dnet.nodes[0].rows)


def test_remote_replicate_rejects_bad_prev(dnet):
    from app.core.ledger import LedgerNode
    row = {"seq": 9999, "ts": 1.0, "prev_h": "ff" * 32,
           "payload_hash": "00" * 32, "type": "test", "payload": "{}"}
    row["h"] = LedgerNode.row_hash(9999, 1.0, "ff" * 32, "00" * 32, "test")
    assert dnet.nodes[0].replicate(row) is False


def test_kill_embedded_guidance():
    import tempfile
    net = LedgerNetwork(Authority(), tempfile.mkdtemp())
    assert net.kill_node(0)["ok"] is False
