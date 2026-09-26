"""test_ledger_majority.py — majority-anchored heal/append, node-signed
checkpoints, roster pinning and station receipts (embedded ledger).

Each attack is simulated by writing the node's store directly (what an evil
admin with disk access does), so the same test runs against old code too.
"""
import base64
import hashlib
import json
import os
import struct

import pytest
from dilithium_py.ml_dsa import ML_DSA_65

from app.core.ledger import LedgerNetwork, LedgerNode


def _authority():
    # The ledger no longer signs with the authority; pass one only if the
    # (independently evolving) crypto module still constructs it trivially.
    try:
        from app.core.crypto import Authority
        return Authority()
    except Exception:
        return None


@pytest.fixture
def net(tmp_path):
    return LedgerNetwork(_authority(), str(tmp_path / "ledger"))


def _fill(net, n=4):
    for i in range(n):
        assert net.append("test", {"i": i})["ack"]


def _hashes(node):
    return [r["h"] for r in node.rows]


def _forge_node(node, from_i=1):
    """Rewrite history from row from_i with every hash recomputed and strip
    checkpoints: the node then passes its OWN self-check."""
    rows = json.loads(json.dumps(node.rows))
    prev = rows[from_i - 1]["h"] if from_i else "00" * 32
    for j in range(from_i, len(rows)):
        r = rows[j]
        if j == from_i:
            p = json.loads(r["payload"])
            p["forged"] = True
            r["payload"] = json.dumps(p, sort_keys=True)
            r["payload_hash"] = hashlib.sha256(r["payload"].encode()).hexdigest()
        r["prev_h"] = prev
        r["h"] = LedgerNode.row_hash(r["seq"], r["ts"], prev, r["payload_hash"], r["type"])
        prev = r["h"]
    node.rows = rows
    node.checkpoints = []
    node._persist()
    assert node.verify()["ok"], "forgery must pass the node's own self-check"


def _rogue_row(node, seq=None):
    rows = node.rows
    payload = json.dumps({"forged": True}, sort_keys=True)
    seq = seq if seq is not None else rows[-1]["seq"] + 1
    r = {"seq": seq, "ts": 1234.5, "prev_h": rows[-1]["h"],
         "payload_hash": hashlib.sha256(payload.encode()).hexdigest(),
         "type": "attest", "payload": payload}
    r["h"] = LedgerNode.row_hash(seq, r["ts"], r["prev_h"], r["payload_hash"], r["type"])
    node.rows = rows + [r]
    node._persist()


# ---------------------------------------------------------------- problem 1: heal
def test_heal_copies_majority_never_the_forgery(net):
    _fill(net)
    honest = _hashes(net.nodes[2])
    _forge_node(net.nodes[0])
    h = net.heal(1)                       # healing a healthy node must not import node0
    assert h["ok"], h["why"]
    assert _hashes(net.nodes[1]) == honest
    assert _hashes(net.nodes[0]) != honest


def test_stripped_forgery_cannot_spread_via_heal(net):
    _fill(net)
    net.checkpoint()
    honest = _hashes(net.nodes[1])
    _forge_node(net.nodes[0])             # forged + checkpoints stripped
    h = net.heal(2)
    assert h["ok"], h["why"]
    assert _hashes(net.nodes[2]) == honest
    assert len(net.nodes[2].checkpoints) >= 1   # signed checkpoints survive
    v = net.verify_all()
    assert v["node0"]["ok"] is False and "DIVERGED" in v["node0"]["why"]
    assert v["node1"]["ok"] and v["node2"]["ok"]


def test_heal_refuses_when_no_majority(net):
    _fill(net)
    _forge_node(net.nodes[0])
    net.nodes[1].tamper_edit(2)           # now all three chains differ
    before = _hashes(net.nodes[1])
    h = net.heal(1)
    assert h["ok"] is False and "REFUSED" in h["why"]
    assert _hashes(net.nodes[1]) == before          # nothing was copied


def test_heal_restores_the_forged_node(net):
    _fill(net)
    net.checkpoint()
    _forge_node(net.nodes[0])
    h = net.heal(0)
    assert h["ok"], h["why"]
    assert _hashes(net.nodes[0]) == _hashes(net.nodes[1])
    v = net.verify_all()
    assert "divergence" not in v and all(v[f"node{i}"]["ok"] for i in range(3))


def test_verify_all_flags_forged_minority(net):
    _fill(net)
    _forge_node(net.nodes[0])
    v = net.verify_all()
    assert v["node0"]["ok"] is False
    assert v["node1"]["ok"] and v["node2"]["ok"]
    assert 0 in v["divergence"]["nodes"]
    assert net.primary is not net.nodes[0]     # reads come from the majority


def test_heal_refuses_when_signed_checkpoint_contradicts_majority(net):
    _fill(net)
    net.checkpoint()                      # all 3 sign root over 4 rows
    # two admins truncate node1+node2 identically: a majority, but it drops
    # rows a node-signed checkpoint covers
    for i in (1, 2):
        net.nodes[i].rows = net.nodes[i].rows[:-1]
        net.nodes[i].checkpoints = []
        net.nodes[i]._persist()
    h = net.heal(0)
    assert h["ok"] is False and "contradict" in h["why"]
    assert len(net.nodes[0].rows) == 4


# ---------------------------------------------------------------- problem 2: append
def test_rogue_extra_row_does_not_block_writes(net):
    _fill(net, 3)
    _rogue_row(net.nodes[0])
    a = net.append("test", {"after": "rogue"})
    assert a["ack"] and sorted(a["acked_by"]) == [1, 2]
    v = net.verify_all()
    assert v["node0"]["ok"] is False and "DIVERGED" in v["node0"]["why"]
    hl = net.health()
    assert hl["quorum_ok"] and 0 in hl["diverged"] and hl["majority"] == [1, 2]
    h = net.heal(0)
    assert h["ok"], h["why"]
    assert _hashes(net.nodes[0]) == _hashes(net.nodes[1])
    assert sorted(net.append("test", {"x": 1})["acked_by"]) == [0, 1, 2]


def test_rogue_huge_seq_does_not_break_append(net):
    _fill(net, 2)
    _rogue_row(net.nodes[0], seq=2 ** 64 - 1)
    a = net.append("test", {"after": "rogue"})
    assert a["ack"] and a["seq"] == 3


def test_no_majority_blocks_writes_honestly(net):
    _fill(net, 3)
    _forge_node(net.nodes[0])
    net.nodes[1].tamper_edit(1)
    a = net.append("test", {"x": 1})
    assert a["ack"] is False and "WRITE BLOCKED" in a["why"]
    assert net.health()["write_state"] == "WRITE BLOCKED"


# ---------------------------------------------------------------- problem 3: node-signed checkpoints
def test_nodes_have_own_identity_and_roster(net, tmp_path):
    pks = set()
    for i, name in enumerate(("node-a", "node-b", "node-c")):
        ipath = tmp_path / "ledger" / name / "identity.json"
        assert ipath.exists()
        pks.add(json.load(open(ipath))["pk"])
    assert len(pks) == 3
    assert set(net.node_roster()) == {"NODE-0", "NODE-1", "NODE-2"}
    assert (tmp_path / "ledger" / "node_roster.json").exists()


def test_node_refuses_to_sign_root_that_does_not_match_its_chain(net):
    _fill(net)
    n = net.nodes[0]
    good = n.merkle_root(4)
    ok = n.sign_checkpoint(good, 4)
    assert "sig" in ok
    bad = n.sign_checkpoint("ab" * 32, 4)
    assert "sig" not in bad and "root mismatch" in bad["refused"]
    assert "sig" not in n.sign_checkpoint(good, 99)          # beyond its chain
    # a node whose own chain is tampered signs nothing; checkpoint still seals 2/3
    net.nodes[0].tamper_edit(1)
    assert "sig" not in n.sign_checkpoint(n.merkle_root(4), 4)
    net.heal(0)
    net.nodes[2].tamper_edit(1)
    cp = net.checkpoint()
    assert {s["id"] for s in cp["sigs"]} == {"NODE-0", "NODE-1"}
    assert net.verify_checkpoint(cp) == 2


def test_duplicate_unknown_and_relabelled_signatures_do_not_count(net):
    _fill(net)
    cp = net.checkpoint()
    s0 = cp["sigs"][0]
    base = {"root": cp["root"], "up_to_seq": cp["up_to_seq"]}
    assert net.verify_checkpoint({**base, "sigs": [s0, dict(s0)]}) == 1
    assert net.verify_checkpoint({**base, "sigs": [{"id": "NODE-9", "sig": s0["sig"]}]}) == 0
    other = "NODE-1" if s0["id"] != "NODE-1" else "NODE-2"
    assert net.verify_checkpoint({**base, "sigs": [s0, {"id": other, "sig": s0["sig"]}]}) == 1
    assert net.verify_checkpoint({**base, "sigs": [s0, {"id": other, "sig": "!!"}]}) == 1
    assert net.verify_checkpoint({**base, "up_to_seq": 3, "sigs": cp["sigs"]}) == 0
    # a stored checkpoint whose signatures degrade to one signer is REJECTED
    n0 = net.nodes[0]
    n0.checkpoints[-1]["sigs"] = [s0, dict(s0)]
    n0._persist()
    v = net.verify_all()
    assert v["node0"]["ok"] is False and "1/2" in v["node0"]["why"]


def test_forged_checkpoint_attack_reports_counts(net):
    _fill(net)
    r = net.attack_forged_checkpoint()
    assert r["ok"] and "REJECTED" in r["why"]
    assert all(c == 1 for c in r["counts"].values())
    assert any("duplicated" in k for k in r["counts"])


def test_checkpoint_needs_two_signers(net):
    _fill(net)
    net.nodes[1].tamper_edit(1)
    net.nodes[2].tamper_edit(2)           # only node0 can sign; also no majority
    with pytest.raises(RuntimeError):
        net.checkpoint()
    assert net.auto_checkpoint()["ok"] is False


def test_identity_key_change_is_flagged_not_accepted(tmp_path):
    d = str(tmp_path / "ledger")
    net = LedgerNetwork(None, d)
    _fill(net)
    pinned = net.node_roster()["NODE-1"]
    # someone swaps node-b's identity key on disk
    pk, priv = ML_DSA_65.keygen()
    ipath = os.path.join(d, "node-b", "identity.json")
    json.dump({"id": "NODE-1", "pk": base64.b64encode(pk).decode(),
               "sk": base64.b64encode(priv).decode()}, open(ipath, "w"))
    net2 = LedgerNetwork(None, d)
    assert 1 in net2.identity_alerts
    assert net2.node_roster()["NODE-1"] == pinned          # not re-pinned
    h = net2.health()
    assert h["nodes"]["node1"]["identity_ok"] is False
    assert "identity" in net2.verify_all()
    cp = net2.checkpoint()                                  # node1 signs with the new key
    assert net2.verify_checkpoint(cp) == 2                  # ...and it does not count


def test_latest_checkpoint_covering_and_export(net, tmp_path):
    _fill(net)
    seq = net.append("attest", {"doc_id": "D"})["seq"]
    assert net.latest_checkpoint_covering(seq) is None
    assert net.auto_checkpoint()["ok"]
    c = net.latest_checkpoint_covering(seq)
    assert c and c["sigs_ok"] >= 2
    ex = net.export_checkpoint()
    assert {"sequence", "merkle_root", "previous_checkpoint_hash", "timestamp",
            "chain_length", "authority_signatures", "node_signatures"} <= set(ex)
    # an external verifier needs only the export file
    msg = b"TraceSeal/ledger-checkpoint/v2\x00" + bytes.fromhex(ex["merkle_root"]) + \
        struct.pack("<Q", ex["sequence"])
    valid = {s["id"] for s in ex["node_signatures"]
             if ML_DSA_65.verify(base64.b64decode(ex["node_public_keys"][s["id"]]),
                                 msg, base64.b64decode(s["sig"]))}
    assert len(valid) >= 2


def test_recovery_drill_uses_node_signatures(net):
    _fill(net)
    net.checkpoint()
    r = net.automated_recovery_test()
    assert r["ok"], r["steps"]


# ---------------------------------------------------------------- problem 4: station receipts
def _attested(net):
    doc_hash = hashlib.sha256(b"doc").digest()
    sid, commit = os.urandom(16), hashlib.sha256(b"commit").digest()
    assert net.append("publish", {"doc_id": "D1", "doc_hash": doc_hash.hex()})["ack"]
    res = net.append("attest", {"doc_id": "D1", "rid": "B", "session_id": sid.hex(),
                                "pn_commit": commit.hex()})
    assert res["ack"]
    binds = struct.pack("<32s16s32sQQ", doc_hash, sid, commit,
                        int(res["row"]["ts"] * 1000), res["seq"])
    return binds, res["seq"]


def test_station_receipt_node_signed(net):
    binds, seq = _attested(net)
    sigs = net.station_receipt(binds, seq)
    assert len(sigs) >= 2
    assert net.verify_receipt(binds, sigs) == len(sigs)
    assert net.verify_receipt(binds, sigs + [dict(sigs[0])]) == len(sigs)
    assert net.verify_receipt(binds[:-1] + b"\x01", sigs) == 0      # other binds
    # a checkpoint signature is not a receipt signature (domain separation)
    cp = net.checkpoint()
    assert net.verify_receipt(binds, cp["sigs"]) == 0


def test_station_receipt_refuses_binds_that_do_not_match_the_row(net):
    binds, seq = _attested(net)
    wrong_time = binds[:80] + struct.pack("<Q", 1) + binds[88:]
    with pytest.raises(RuntimeError):
        net.station_receipt(wrong_time, seq)
    with pytest.raises(RuntimeError):
        net.station_receipt(binds, seq + 50)


def test_station_receipt_needs_two_nodes(net):
    binds, seq = _attested(net)
    net.set_node_state(0, False)
    assert len(net.station_receipt(binds, seq)) == 2
    net.set_node_state(1, False)
    with pytest.raises(RuntimeError):
        net.station_receipt(binds, seq)
