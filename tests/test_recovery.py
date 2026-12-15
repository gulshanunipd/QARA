"""Crash recovery, state transfer, concurrency and anti-rollback (implementation side of INV-1, INV-5, INV-6).

These tests target properties that the TLA+ models assume but do not prove for the
Python code: a restarted honest validator keeps its vote locks and revocations, a
lagging replica catches up only through quorum-certified blocks, concurrent rounds
for many nodes leave all replicas in the same per-node state, and a proposer cannot
roll a node back to an older (still validly signed) manifest.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from aisemes.consensus.messages import CommitCertificate
from aisemes.consensus.validator import Validator, check_certificate
from aisemes.testbed import build_testbed

from .test_consensus import make_bundle


def restart(tb, i):
    """Replace validator i by a fresh object that reloads its ledger and journals from disk."""
    old = tb.validators[i]
    new = Validator(old.id, old.key, tb.trust, ledger_path=old.ledger.path)
    tb.validators[i] = new
    tb.verifier.coordinator.t.validators[old.id] = new
    return new


@pytest.fixture
def tbl(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", n_validators=4, ledger_dir=tmp_path / "ledgers", byzantine={3: "accept_all"},
                       commit_policy="every")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    return tb


def _double_finality(tb, drop_journal: bool) -> tuple[bool, bool]:
    """Equivocating proposer, one Byzantine validator (v3) and a crash-restart of honest v0."""
    b1, b2 = make_bundle(tb, "n"), make_bundle(tb, "n")
    assert b1.proposal.body.version == b2.proposal.body.version
    acc1 = [v.vote(b1) for v in (tb.validators[0], tb.validators[1], tb.validators[3])]
    if drop_journal:
        tb.validators[0]._vote_journal.unlink()
    v0 = restart(tb, 0)
    acc2 = [v.vote(b2) for v in (v0, tb.validators[2], tb.validators[3])]
    c1 = CommitCertificate(proposal=b1.proposal, votes=[v for v in acc1 if v.body.vote == "ACCEPT"])
    c2 = CommitCertificate(proposal=b2.proposal, votes=[v for v in acc2 if v.body.vote == "ACCEPT"])
    return check_certificate(c1, tb.trust)[0], check_certificate(c2, tb.trust)[0]


def test_restarted_validator_keeps_slot_lock(tbl):
    ok1, ok2 = _double_finality(tbl, drop_journal=False)
    assert ok1 and not ok2
    assert "SLOT_ALREADY_VOTED" in tbl.validators[0].vote(make_bundle(tbl, "n")).body.reasons


def test_without_vote_journal_a_crash_breaks_inv6(tbl):
    """Documents why the journal exists: losing the slot lock lets two certificates form."""
    ok1, ok2 = _double_finality(tbl, drop_journal=True)
    assert ok1 and ok2


def test_torn_vote_journal_tail_is_ignored(tbl):
    b = make_bundle(tbl, "n")
    assert tbl.validators[0].vote(b).body.vote == "ACCEPT"
    with open(tbl.validators[0]._vote_journal, "a") as fh:
        fh.write('{"node_id":"n","vers')  # crash in the middle of a write
    v0 = restart(tbl, 0)
    assert v0._slot_votes[("n", 1)] == b.proposal.proposal_id


def test_restarted_validator_keeps_revocations(tbl):
    kid = tbl.agents["n"].key.key_id
    tbl.verifier.revoke_node_key("n", reason="test")
    v1 = restart(tbl, 1)
    assert kid in v1.revoked


def test_lagging_validator_catches_up_with_certified_blocks(tbl):
    t = tbl.verifier.coordinator.t
    down = tbl.validators[2]

    def unavailable(*a, **k):
        raise TimeoutError("validator down")

    t.validators[down.id] = type("Down", (), {"vote": unavailable, "commit": unavailable,
                                              "apply_revocation": unavailable, "ledger": down.ledger})()
    for _ in range(3):
        assert tbl.attest("n").finality == "final"
    assert down.ledger.height == 0
    restart(tbl, 2)  # comes back with its old (empty) replica
    assert tbl.attest("n").finality == "final"  # its stale vote is outvoted; repair runs after commit
    tbl.verifier.coordinator.drain()
    states = {v.id: v.ledger.node_state("n") for v in tbl.validators}
    assert len(set(states.values())) == 1 and states[down.id][0] == 4


def test_repair_redelivers_missed_revocation(tbl):
    t = tbl.verifier.coordinator.t
    v2 = tbl.validators[2]
    orig = v2.apply_revocation
    v2.apply_revocation = lambda n: (_ for _ in ()).throw(TimeoutError("down"))
    kid = tbl.agents["n"].key.key_id
    tbl.verifier.revoke_node_key("n", reason="test")
    assert kid not in v2.revoked
    v2.apply_revocation = orig
    tbl.verifier.coordinator.repair(v2.id)
    assert kid in v2.revoked
    assert t is tbl.verifier.coordinator.t


def test_repair_rejects_forged_blocks_from_a_faulty_peer(tbl):
    """A peer can withhold blocks during state transfer, but cannot insert one without a quorum."""
    b = make_bundle(tbl, "n")
    forged = CommitCertificate(proposal=b.proposal, votes=[tbl.validators[3].vote(b)])  # 1 vote < q
    ok, why = tbl.validators[0].commit(forged)
    assert not ok and why.startswith("NO_QUORUM")
    assert tbl.validators[0].ledger.height == 0


def test_proposer_cannot_roll_back_manifest_version(tbl):
    b = make_bundle(tbl, "n")
    mv = b.evidence.body.manifest_version
    for v in tbl.validators[:3]:
        v.ledger.manifest_versions["n"] = mv + 1  # a newer manifest was already committed
        assert "MANIFEST_ROLLBACK" in v.validate(b)
    cert = CommitCertificate(proposal=b.proposal, votes=[tbl.validators[3].vote(b)] * 3)
    assert tbl.validators[0].ledger.can_extend(cert) == (False, "MANIFEST_ROLLBACK")


def test_proposal_must_carry_evidence_manifest_version(tbl):
    b = make_bundle(tbl, "n")
    body = b.proposal.body.model_copy(update={"manifest_version": b.evidence.body.manifest_version + 1})
    from aisemes.consensus.messages import SignedProposal
    from aisemes.crypto import CTX_PROPOSAL
    sp = SignedProposal(body=body, signature=tbl.vkey.sign(CTX_PROPOSAL, body.model_dump(mode="json")))
    assert "MANIFEST_VERSION_MISMATCH" in tbl.validators[0].validate(b.model_copy(update={"proposal": sp}))


def test_concurrent_rounds_for_many_nodes_keep_replicas_consistent(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", n_validators=4, ledger_dir=tmp_path / "ledgers", commit_policy="every")
    nodes = [f"n{i:02d}" for i in range(12)]
    for n in nodes:
        tb.add_node(n, alpine, small_services, tmp_path / "nodes")
    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda n: [tb.attest(n) for _ in range(3)], nodes))
    assert all(r.status == "PASS" and r.finality == "final" for rs in res for r in rs)
    for n in nodes:
        assert len({v.ledger.node_state(n) for v in tb.validators}) == 1
        assert tb.validators[0].ledger.node_state(n)[0] == 3
    # every replica reloads its own file and re-verifies all certificates
    for i in range(4):
        assert restart(tb, i).ledger.height == 36


def test_stranded_slot_is_redriven_after_partition_heals(tmp_path, alpine, small_services):
    """A round without quorum leaves honest slot locks; the verifier re-drives the same proposal."""
    tb = build_testbed(tmp_path / "s", n_validators=4, ledger_dir=tmp_path / "ledgers", commit_policy="every")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    t = tb.verifier.coordinator.t
    saved = {v.id: v for v in tb.validators[2:]}

    def unavailable(*a, **k):
        raise TimeoutError("partitioned")

    for vid, v in saved.items():
        t.validators[vid] = type("Cut", (), {"vote": unavailable, "commit": unavailable,
                                             "apply_revocation": unavailable, "ledger": v.ledger})()
    assert tb.attest("n").finality == "pending"          # 2 of 4 accept, q = 3: no finality
    assert "n" in tb.verifier._stranded
    t.validators.update(saved)                            # partition heals
    r = tb.attest("n")                                    # stranded proposal is re-driven first
    tb.verifier.coordinator.drain()
    outcomes = [rr.outcome for rr in tb.verifier.round_log]
    assert outcomes[:2] == ["pending", "final"]           # same proposal id, now with a quorum
    assert tb.verifier.round_log[0].proposal_id == tb.verifier.round_log[1].proposal_id
    assert {v.ledger.node_state("n")[0] for v in tb.validators} == {1}
    assert r.status == "PASS" and r.finality == "superseded"
    assert tb.attest("n").finality == "final"            # the node is live again
    tb.verifier.coordinator.drain()
    assert {v.ledger.node_state("n")[0] for v in tb.validators} == {2}


def test_round_rejected_by_lagging_replicas_is_redriven(tmp_path, alpine, small_services, monkeypatch):
    """Replicas that missed a commit reject the next proposal (VERSION_DISCONTINUITY). The honest
    validators that accepted it are locked; after state transfer the same proposal is re-driven."""
    tb = build_testbed(tmp_path / "s", n_validators=4, ledger_dir=tmp_path / "ledgers", commit_policy="every")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    co = tb.verifier.coordinator
    monkeypatch.setattr(co, "_follow_up", lambda *a: None)       # no background catch-up
    v2, v3 = tb.validators[2], tb.validators[3]
    c2, c3 = v2.commit, v3.commit
    v2.commit = v3.commit = lambda cert: (False, "lost")         # both miss commit 1
    assert tb.attest("n").finality == "final"
    v2.commit, v3.commit = c2, c3
    assert v2.ledger.height == v3.ledger.height == 0
    r = tb.attest("n")
    assert r.finality == "rejected"
    assert all("VERSION_DISCONTINUITY" in rs for vid, rs in tb.verifier.round_log[-1].reject_reasons.items())
    assert "n" in tb.verifier._stranded
    monkeypatch.undo()
    r = tb.attest("n")                                           # repairs v2, v3, then re-drives the slot
    co.drain()
    assert r.finality == "superseded"                            # its evidence predates the re-driven state
    assert tb.verifier.round_log[-1].outcome == "final"
    assert tb.verifier.round_log[-1].proposal_id == tb.verifier.round_log[-2].proposal_id
    assert tb.attest("n").finality == "final"
    co.drain()
    assert len({v.ledger.node_state("n") for v in tb.validators}) == 1


def test_no_second_value_proposed_while_slot_is_stranded(tmp_path, alpine, small_services):
    """If re-driving a stranded proposal still finds no quorum, new evidence is deferred rather than
    proposed for the same slot (which would split the honest locks and block the slot for good)."""
    tb = build_testbed(tmp_path / "s", n_validators=4, ledger_dir=tmp_path / "ledgers", commit_policy="every")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    t = tb.verifier.coordinator.t
    saved = {v.id: v for v in tb.validators[2:]}

    def unavailable(*a, **k):
        raise TimeoutError("partitioned")

    for vid, v in saved.items():
        t.validators[vid] = type("Cut", (), {"vote": unavailable, "commit": unavailable,
                                             "apply_revocation": unavailable, "ledger": v.ledger})()
    assert tb.attest("n").finality == "pending"
    pid = tb.verifier.round_log[-1].proposal_id
    assert tb.attest("n").finality == "deferred"         # still partitioned: no second value proposed
    assert {rr.proposal_id for rr in tb.verifier.round_log} == {pid}
    assert all(len({p for (n, v), p in val._slot_votes.items()}) <= 1 for val in tb.validators[:2])
    t.validators.update(saved)
    assert tb.attest("n").finality == "superseded"       # healed: the original proposal is finalised
    assert tb.attest("n").finality == "final"
    tb.verifier.coordinator.drain()
    assert {v.ledger.node_state("n")[0] for v in tb.validators} == {2}
