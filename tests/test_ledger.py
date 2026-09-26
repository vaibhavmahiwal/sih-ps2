"""test_ledger.py — chain tamper detection, quorum heal, forged checkpoints (item 26)."""
import pytest

from app.core.ledger import LedgerNetwork


@pytest.fixture
def net(tmp_path):
    # authority=None: checkpoints are signed by the ledger nodes' own keys,
    # the ledger must not depend on the authority object at all.
    return LedgerNetwork(None, str(tmp_path / "ledger"))


def _fill(net, n=4):
    for i in range(n):
        r = net.append("test", {"i": i})
        assert r["ack"]


def test_quorum_append_and_verify(net):
    _fill(net)
    v = net.verify_all()
    assert all(v[f"node{i}"]["ok"] for i in range(3))


def test_deleted_event_rejected(net):
    _fill(net)
    assert net.attack_delete_row(0, 1)["ok"]
    assert not net.nodes[0].verify()["ok"]


def test_modified_event_rejected(net):
    _fill(net)
    assert net.attack_edit_row(0, 1)["ok"]
    assert not net.nodes[0].verify()["ok"]


def test_reordered_event_rejected(net):
    _fill(net)
    assert net.attack_reorder(0, 1)["ok"]
    assert not net.nodes[0].verify()["ok"]


def test_truncated_event_rejected(net):
    _fill(net)
    assert net.attack_truncate_tail(0)["ok"]
    assert "divergence" in net.verify_all() or not net.nodes[0].verify()["ok"]


def test_quorum_heal(net):
    _fill(net)
    net.attack_edit_row(0, 1)
    h = net.heal(0)
    assert h["ok"] and net.nodes[0].verify()["ok"]


def test_forged_checkpoint_rejected(net):
    _fill(net)
    r = net.attack_forged_checkpoint()
    assert r["ok"] and "REJECTED" in r["why"]
    # one stolen node key + rogue sig, and the stolen sig duplicated: 1/2 each
    assert set(r["counts"].values()) == {1}


def test_real_checkpoint_verifies(net):
    _fill(net)
    cp = net.checkpoint()
    assert net.verify_checkpoint(cp) == 3          # all three nodes co-signed
    assert {s["id"] for s in cp["sigs"]} == {"NODE-0", "NODE-1", "NODE-2"}
    assert net.verify_all()["node0"]["ok"]
    assert net.health()["checkpoint_sigs_ok"]
