"""AT-09 (validator voting), AT-10 (quorum), S9, ledger integrity, AT-12, NFR-03."""

import json
import random
import time

import pytest

from aisemes.consensus.coordinator import Coordinator, LocalTransport
from aisemes.consensus.ledger import Ledger, LedgerCorrupt
from aisemes.consensus.messages import (
    CommitCertificate,
    ProposalBody,
    ProposalBundle,
    SignedProposal,
    fault_bound,
    quorum_size,
)
from aisemes.consensus.validator import check_certificate
from aisemes.crypto import CTX_PROPOSAL, SigningKey
from aisemes.db import AuditEntry
from aisemes.policy import POLICY_VERSION
from aisemes.testbed import build_testbed

from .conftest import tamper


@pytest.mark.parametrize("n,f,q", [(1, 0, 1), (3, 0, 2), (4, 1, 3), (5, 1, 4), (7, 2, 5), (10, 3, 7), (13, 4, 9)])
def test_quorum_arithmetic(n, f, q):
    assert fault_bound(n) == f and quorum_size(n) == q
    assert 2 * q - n >= f + 1          # quorum intersection contains an honest validator
    assert n - f >= q                  # honest validators alone can reach quorum


def make_bundle(tb, node, *, status=None, tamper_root=False):
    """Build a proposal bundle exactly as the verifier would, optionally lying about the verdict."""
    ag = tb.agents[node]
    ch = tb.verifier.issue_challenge(node)
    ev = ag.answer(ch)
    r = tb.verifier.submit_evidence(ev, finalise=False)
    body = ProposalBody(node_id=node, version=ch.body.state_version + 1, prev_ghv=ch.body.prev_ghv, ghv=ev.body.ghv,
                        lhv_root=ev.body.lhv_root, evidence_digest=ev.evidence_id, challenge_id=ch.body.challenge_id,
                        status=status or r.status, reasons=r.reason_codes, policy_version=POLICY_VERSION,
                        event_id=ch.body.challenge_id, proposer_id="verifier-1", proposer_key_id=tb.vkey.key_id,
                        created_at_ms=int(time.time() * 1000), manifest_version=ev.body.manifest_version)
    sp = SignedProposal(body=body, signature=tb.vkey.sign(CTX_PROPOSAL, body.model_dump(mode="json")))
    return ProposalBundle(proposal=sp, evidence=ev, manifest=ag.manifest, challenge=ch,
                          node_cert=tb.verifier.node_certificate(node, ag.key.key_id))


# ------------------------------------------------------------------ AT-10
def test_at10_finality_only_with_quorum(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", n_validators=4, byzantine={0: "silent", 1: "silent"})
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    r = tb.attest("n")
    assert r.status == "PASS" and r.finality == "pending"   # 2 of 4 respond, q = 3
    assert all(v.ledger.height == 0 for v in tb.validators)


@pytest.mark.parametrize("behaviour", ["silent", "reject_all", "bad_sig", "wrong_id", "accept_all"])
@pytest.mark.parametrize("n", [4, 7, 10])
def test_at10_finality_with_f_faulty_validators(tmp_path, alpine, small_services, behaviour, n):
    f = fault_bound(n)
    tb = build_testbed(tmp_path / "s", n_validators=n, byzantine={i: behaviour for i in range(f)})
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    r = tb.attest("n")
    assert r.finality == "final"
    honest = tb.validators[f:]
    assert all(v.ledger.height == 1 for v in honest)
    cert = tb.verifier.round_log[-1].certificate
    assert check_certificate(cert, tb.trust)[0]
    assert len({v.body.validator_id for v in cert.votes}) >= quorum_size(n)


def test_at09_proposer_lying_about_verdict_rejected(tb, node):
    tamper(tb.roots[node] / "bin" / "busybox")
    bundle = make_bundle(tb, node, status="PASS")  # true verdict is FAIL
    rr = tb.verifier.coordinator.run_round(bundle)
    assert rr.outcome == "rejected" and rr.accept == 0
    assert all("VERDICT_MISMATCH:FAIL" in rs for rs in rr.reject_reasons.values())


def test_at09_invalid_votes_do_not_count(tb, node):
    bundle = make_bundle(tb, node)
    pid = bundle.proposal.proposal_id
    votes = [v.vote(bundle) for v in tb.validators]
    forged = votes[0].model_copy(update={"signature": votes[1].signature})
    dup = [votes[0]] * 4
    assert not check_certificate(CommitCertificate(proposal=bundle.proposal, votes=dup), tb.trust)[0]
    assert not check_certificate(CommitCertificate(proposal=bundle.proposal, votes=[forged, votes[1]]), tb.trust)[0]
    assert check_certificate(CommitCertificate(proposal=bundle.proposal, votes=votes[:3]), tb.trust)[0]
    # a vote for another proposal id does not count
    other = votes[2].body.model_copy(update={"proposal_id": "0" * 64})
    from aisemes.consensus.messages import SignedVote
    from aisemes.crypto import CTX_VOTE
    k = tb.validators[2].key
    v_other = SignedVote(body=other, signature=k.sign(CTX_VOTE, other.model_dump(mode="json")))
    assert not check_certificate(CommitCertificate(proposal=bundle.proposal, votes=[votes[0], votes[1], v_other]),
                                 tb.trust)[0]
    assert pid


def test_at09_revoked_node_evidence_rejected_by_validators(tb, node):
    tb.verifier.revoke_node_key(node, reason="stolen key")
    assert all(tb.agents[node].key.key_id in v.revoked for v in tb.validators)
    # proposer misbehaves and proposes PASS for evidence from the revoked key
    bundle = make_bundle(tb, node, status="PASS")
    rr = tb.verifier.coordinator.run_round(bundle)
    assert rr.outcome == "rejected"


def test_revocation_notice_must_be_admin_signed(tb, node):
    from aisemes.consensus.messages import RevocationNotice
    fake = RevocationNotice.issue(SigningKey.generate(), 99, tb.agents[node].key.key_id, node, 0)
    assert tb.validators[0].apply_revocation(fake) is False


def test_s9_conflicting_proposals_at_most_one_final(tmp_path, alpine, small_services):
    """Equivocating proposer + f accept-all Byzantine validators: never two finals for a slot (INV-6)."""
    tb = build_testbed(tmp_path / "s", n_validators=4, byzantine={3: "accept_all"})
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    b1 = make_bundle(tb, "n")
    b2 = make_bundle(tb, "n")  # same slot (version 1), different challenge/ghv
    assert b1.proposal.body.version == b2.proposal.body.version == 1
    assert b1.proposal.proposal_id != b2.proposal.proposal_id
    honest = tb.validators[:3]
    votes1 = [v.vote(b1) for v in honest[:2]] + [tb.validators[3].vote(b1)]
    votes2 = [honest[2].vote(b2), tb.validators[3].vote(b2)] + [v.vote(b2) for v in honest[:2]]
    acc1 = [v for v in votes1 if v.body.vote == "ACCEPT"]
    acc2 = [v for v in votes2 if v.body.vote == "ACCEPT"]
    c1 = CommitCertificate(proposal=b1.proposal, votes=acc1)
    c2 = CommitCertificate(proposal=b2.proposal, votes=acc2)
    ok1, ok2 = check_certificate(c1, tb.trust)[0], check_certificate(c2, tb.trust)[0]
    assert not (ok1 and ok2)
    assert ok1 and not ok2
    assert len(honest[0].equivocations) == 1  # the double proposal is detected
    for v in honest:
        v.commit(c1)
        assert not v.commit(c2)[0]
        assert v.ledger.height == 1


def test_randomised_safety_under_byzantine_schedules(tmp_path, alpine, small_services):
    """Randomised adversarial schedules: honest ledgers never diverge (INV-5, INV-6)."""
    rng = random.Random(7)
    for trial in range(6):
        n = rng.choice([4, 7])
        f = fault_bound(n)
        byz = {i: rng.choice(["accept_all", "reject_all", "silent", "bad_sig"]) for i in rng.sample(range(n), f)}
        tb = build_testbed(tmp_path / f"s{trial}", n_validators=n, byzantine=byz)
        tb.add_node("n", alpine, small_services, tmp_path / f"nodes{trial}")
        for step in range(6):
            if rng.random() < 0.4:
                tamper(tb.roots["n"] / "etc" / "hostname", bytes([rng.randrange(256)]))
            if rng.random() < 0.3:  # equivocation attempt for the same slot
                bs = [make_bundle(tb, "n") for _ in range(2)]
                order = list(range(n))
                for b in bs:
                    rng.shuffle(order)
                    acc = []
                    for i in order:
                        try:
                            acc.append(tb.validators[i].vote(b))
                        except TimeoutError:
                            pass
                    acc = [v for v in acc if v.body.vote == "ACCEPT"]
                    cert = CommitCertificate(proposal=b.proposal, votes=acc)
                    if check_certificate(cert, tb.trust)[0]:
                        for j, v in enumerate(tb.validators):
                            if j not in byz:
                                v.commit(cert)
            else:
                tb.attest("n")
        honest = [v for i, v in enumerate(tb.validators) if i not in byz]
        heads = {}
        for v in honest:
            for b in v.ledger.blocks:
                p = b["commit"]["proposal"]["body"]
                key = (p["node_id"], p["version"])
                heads.setdefault(key, p["ghv"])
                assert heads[key] == p["ghv"], "conflicting finalised state"
            # continuity inside each replica
            vers = [b["commit"]["proposal"]["body"]["version"] for b in v.ledger.blocks]
            assert vers == list(range(1, len(vers) + 1))


# -------------------------------------------------------------- ledger
def test_ledger_rejects_discontinuous_commit(tb, node):
    assert tb.attest(node).finality == "final"
    cert = tb.verifier.round_log[-1].certificate
    lg = tb.validators[0].ledger
    assert lg.height == 1
    assert lg.append(cert)["height"] == 0  # idempotent re-delivery
    p = cert.proposal.body.model_copy(update={"version": 5})
    sp = SignedProposal(body=p, signature=tb.vkey.sign(CTX_PROPOSAL, p.model_dump(mode="json")))
    with pytest.raises(LedgerCorrupt):
        lg.append(CommitCertificate(proposal=sp, votes=cert.votes))


def test_ledger_persistence_reload_and_tamper_detection(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", ledger_dir=tmp_path / "led")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    tb.attest("n")
    tamper(tb.roots["n"] / "etc" / "group")
    tb.attest("n")
    path = tmp_path / "led" / "validator-0.jsonl"
    v0 = tb.validators[0]
    re = Ledger(path, cert_check=lambda c, _: check_certificate(c, tb.trust))
    assert re.height == 2 and re.head == v0.ledger.head and re.state == v0.ledger.state
    # torn final write is discarded
    with open(path, "a") as fh:
        fh.write('{"height": 2, "prev')
    assert Ledger(path, cert_check=lambda c, _: check_certificate(c, tb.trust)).height == 2
    # editing a committed block is detected
    lines = path.read_text().splitlines()
    blk = json.loads(lines[0])
    blk["commit"]["proposal"]["body"]["status"] = "FAIL"
    lines[0] = json.dumps(blk)
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(LedgerCorrupt):
        Ledger(path, cert_check=lambda c, _: check_certificate(c, tb.trust))


def test_ledger_rejects_certificate_without_quorum_on_reload(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", ledger_dir=tmp_path / "led")
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    tb.attest("n")
    path = tmp_path / "led" / "validator-1.jsonl"
    blk = json.loads(path.read_text().splitlines()[0])
    blk["commit"]["votes"] = blk["commit"]["votes"][:1]
    from aisemes.crypto import digest
    blk["block_hash"] = digest({k: blk[k] for k in ("height", "prev_hash", "ts_ms", "commit")})
    path.write_text(json.dumps(blk) + "\n")
    with pytest.raises(LedgerCorrupt, match="NO_QUORUM"):
        Ledger(path, cert_check=lambda c, _: check_certificate(c, tb.trust))


# ---------------------------------------------------------------- AT-12
def test_at12_audit_attribution_and_tamper_evidence(tb, node):
    tb.attest(node)
    tb.verifier.registry.set_node_status(node, "suspended", actor="alice", reason="maintenance")
    rows = tb.verifier.audit.query(subject=node)
    acts = {(e.actor, e.action) for e in rows}
    assert ("admin", "node.enrol") in acts and ("alice", "node.status") in acts
    assert any(a == "attestation.decision" for _, a in acts)
    assert tb.verifier.audit.verify_chain() == (True, None)
    with tb.db.session() as s:
        e = s.get(AuditEntry, 2)
        e.detail = {**e.detail, "forged": True}
    ok, bad = tb.verifier.audit.verify_chain()
    assert not ok and bad == 2


def test_audit_deletion_detected(tb, node):
    tb.attest(node)
    with tb.db.session() as s:
        s.delete(s.get(AuditEntry, 1))
    assert tb.verifier.audit.verify_chain()[0] is False


# --------------------------------------------------------------- NFR-03
def test_nfr03_restart_preserves_security_state(tmp_path, alpine, small_services):
    from aisemes.config import Settings
    from aisemes.runtime import build_context
    s = Settings(data_dir=tmp_path / "d")
    ctx = build_context(s)
    from aisemes.agent.prover import ProverAgent
    from aisemes.manifest import build_manifest
    k = SigningKey.generate()
    ctx.verifier.registry.enrol_node("n", k.public_b64, owner="o")
    sm = build_manifest("n", alpine, small_services, ctx.admin)
    ctx.verifier.store_manifest(sm)
    ag = ProverAgent("n", k, alpine, sm, {ctx.admin.key_id: ctx.admin.public_b64}, {ctx.vkey.key_id: ctx.vkey.public_b64})
    ev = ag.answer(ctx.verifier.issue_challenge("n"))
    r = ctx.verifier.submit_evidence(ev)
    assert r.status == "PASS" and r.finality == "final"
    heights = [v.ledger.height for v in ctx.local_validators]
    del ctx
    ctx2 = build_context(s)  # "restart"
    assert [v.ledger.height for v in ctx2.local_validators] == heights
    r2 = ctx2.verifier.submit_evidence(ev)
    assert r2.status == "FAIL" and r2.reason_codes == ["REPLAY"]
    assert ctx2.verifier.current_state("n")[0] == 1
    assert ctx2.verifier.audit.verify_chain()[0]
    ev3 = ag.answer(ctx2.verifier.issue_challenge("n"))
    assert ctx2.verifier.submit_evidence(ev3).status == "PASS"


def test_coordinator_counts_and_timeouts(tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", n_validators=4, byzantine={0: "silent"})
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    tb.attest("n")
    rr = tb.verifier.round_log[-1]
    assert (rr.accept, rr.reject, rr.no_response, rr.quorum, rr.outcome) == (3, 0, 1, 3, "final")
    assert rr.commit_acks == 3
    c = Coordinator(LocalTransport(tb.validators), tb.trust, vote_timeout_s=0.5)
    assert c.trust.quorum == 3
