"""Proposal broadcast, vote collection and quorum finalisation (FR-12, FR-14).

The coordinator runs inside the verifier. It is *not* the authority for
finality: a transition is final only when a commit certificate with a quorum of
independent validator signatures exists, and every replica re-checks that
certificate before appending it.
"""

from __future__ import annotations

import time
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Protocol

import httpx

from ..crypto import CTX_VOTE, verify
from .messages import CommitCertificate, ProposalBundle, RevocationNotice, SignedVote
from .validator import Trust, check_certificate


class Transport(Protocol):
    validator_ids: list[str]

    def request_vote(self, vid: str, bundle: ProposalBundle, timeout: float) -> SignedVote: ...
    def deliver_commit(self, vid: str, cert: CommitCertificate, timeout: float) -> bool: ...
    def deliver_revocation(self, vid: str, notice: RevocationNotice, timeout: float) -> bool: ...


class LocalTransport:
    """Direct calls to in-process validators (experiments, tests, single-host profile)."""

    def __init__(self, validators):
        self.validators = {v.id: v for v in validators}
        self.validator_ids = list(self.validators)

    def request_vote(self, vid, bundle, timeout):
        return self.validators[vid].vote(bundle)

    def deliver_commit(self, vid, cert, timeout):
        return self.validators[vid].commit(cert)[0]

    def deliver_revocation(self, vid, notice, timeout):
        return self.validators[vid].apply_revocation(notice)

    def fetch_commits(self, vid, start, timeout):
        return [CommitCertificate.model_validate(c) for c in self.validators[vid].ledger.commits(start)]

    def height(self, vid, timeout):
        return self.validators[vid].ledger.height


class HttpTransport:
    """Validators as separate services (Docker Compose profile). Uses TLS when the URLs are https."""

    def __init__(self, endpoints: dict[str, str], token: str | None = None, verify_tls: str | bool = True,
                 client_cert: tuple[str, str] | None = None):
        self.endpoints = dict(endpoints)
        self.validator_ids = list(endpoints)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        from ..tlsutil import verify_param
        self.client = httpx.Client(headers=headers, verify=verify_param(verify_tls), cert=client_cert)

    def request_vote(self, vid, bundle, timeout):
        r = self.client.post(f"{self.endpoints[vid]}/api/v1/validator/vote", timeout=timeout,
                             content=bundle.model_dump_json(), headers={"Content-Type": "application/json"})
        r.raise_for_status()
        return SignedVote.model_validate_json(r.content)

    def deliver_commit(self, vid, cert, timeout):
        r = self.client.post(f"{self.endpoints[vid]}/api/v1/validator/commit", timeout=timeout,
                             content=cert.model_dump_json(), headers={"Content-Type": "application/json"})
        return r.status_code == 200 and r.json().get("ok", False)

    def deliver_revocation(self, vid, notice, timeout):
        r = self.client.post(f"{self.endpoints[vid]}/api/v1/validator/revocations", timeout=timeout,
                             content=notice.model_dump_json(), headers={"Content-Type": "application/json"})
        return r.status_code == 200

    def fetch_commits(self, vid, start, timeout):
        r = self.client.get(f"{self.endpoints[vid]}/api/v1/validator/commits", params={"start": start},
                            timeout=timeout)
        r.raise_for_status()
        return [CommitCertificate.model_validate(c) for c in r.json()["commits"]]

    def height(self, vid, timeout):
        r = self.client.get(f"{self.endpoints[vid]}/healthz", timeout=timeout)
        r.raise_for_status()
        return int(r.json()["height"])


@dataclass
class RoundResult:
    proposal_id: str
    outcome: str  # final | rejected | pending
    accept: int
    reject: int
    no_response: int
    quorum: int
    certificate: CommitCertificate | None = None
    reject_reasons: dict[str, list[str]] = field(default_factory=dict)
    latency_ms: float = 0.0
    commit_acks: int = 0


class Coordinator:
    def __init__(self, transport: Transport, trust: Trust, vote_timeout_s: float = 5.0, workers: int = 16):
        self.t = transport
        self.trust = trust
        self.timeout = vote_timeout_s
        self.pool = ThreadPoolExecutor(max_workers=max(workers, len(transport.validator_ids)))
        self.notices: list[RevocationNotice] = []  # re-delivered to replicas that missed them
        self.repairs = 0
        self.bg_pool = ThreadPoolExecutor(max_workers=4)
        self._bg: list = []
        self._bg_lock = threading.Lock()
        self._repairing: set[str] = set()
        self._repair_again: set[str] = set()
        self._repair_extra: dict[str, list] = {}
        self._behind: set[str] = set()

    def _valid_vote(self, vid: str, sv: SignedVote, pid: str) -> bool:
        reg = self.trust.validator_keys.get(vid)
        b = sv.body
        return (reg is not None and b.validator_id == vid and b.validator_key_id == reg[0]
                and b.proposal_id == pid and verify(reg[1], CTX_VOTE, b.model_dump(mode="json"), sv.signature))

    def run_round(self, bundle: ProposalBundle) -> RoundResult:
        """Collect votes until a quorum accepts, a quorum is impossible, or the timeout expires.

        The round does not wait for the slowest validator: it returns as soon as the
        outcome is decided, so an unreachable replica costs nothing once q others answered.
        Commit delivery to the remaining replicas and state transfer to lagging ones run in
        the background (``drain`` waits for them)."""
        t0 = time.perf_counter()
        pid = bundle.proposal.proposal_id
        q, n = self.trust.quorum, self.trust.n
        futs = {self.pool.submit(self.t.request_vote, vid, bundle, self.timeout): vid
                for vid in self.t.validator_ids}
        accepts: list[SignedVote] = []
        reject = failed = 0
        reasons: dict[str, list[str]] = {}
        pending = set(futs)
        deadline = t0 + self.timeout
        while pending and len(accepts) < q and n - reject - failed >= q:
            left = deadline - time.perf_counter()
            if left <= 0:
                break
            done, pending = wait(pending, timeout=left, return_when=FIRST_COMPLETED)
            for f in done:
                vid = futs[f]
                try:
                    sv = f.result()
                except Exception:
                    failed += 1
                    continue
                if not self._valid_vote(vid, sv, pid):
                    reasons[vid] = ["INVALID_VOTE"]
                    failed += 1
                    continue
                if sv.body.vote == "ACCEPT":
                    accepts.append(sv)
                else:
                    reject += 1
                    reasons[vid] = sv.body.reasons
        behind = [vid for vid, rs in reasons.items()
                  if "VERSION_DISCONTINUITY" in rs or "CHALLENGE_ALREADY_FINAL" in rs]
        if behind:
            with self._bg_lock:
                self._behind.update(behind)
            for vid in behind:  # state transfer in the background
                self._bg_submit(self.repair, vid)
        no_resp = n - len(accepts) - reject - sum(1 for r in reasons.values() if r == ["INVALID_VOTE"])
        res = RoundResult(pid, "pending", len(accepts), reject, no_resp, q, reject_reasons=reasons)
        if len(accepts) >= q:
            cert = CommitCertificate(proposal=bundle.proposal,
                                     votes=sorted(accepts, key=lambda v: v.body.validator_id)[:q])
            ok, _ = check_certificate(cert, self.trust)
            if ok:
                res.outcome = "final"
                res.certificate = cert
                res.latency_ms = (time.perf_counter() - t0) * 1000  # certificate exists: final
                cfuts = {self.pool.submit(self.t.deliver_commit, vid, cert, self.timeout): vid
                         for vid in self.t.validator_ids}
                acked: set[str] = set()
                cp = set(cfuts)
                while cp and len(acked) < q:
                    d2, cp = wait(cp, timeout=self.timeout, return_when=FIRST_COMPLETED)
                    if not d2:
                        break
                    acked |= {cfuts[f] for f in d2 if f.exception() is None and f.result()}
                res.commit_acks = len(acked)
                self._bg_submit(self._follow_up, cfuts, cert)
                return res
        elif n - reject < q:
            res.outcome = "rejected"
        res.latency_ms = (time.perf_counter() - t0) * 1000
        return res

    def _bg_submit(self, fn, *a):
        with self._bg_lock:
            self._bg = [f for f in self._bg if not f.done()]
            self._bg.append(self.bg_pool.submit(fn, *a))

    def drain(self, timeout: float | None = None) -> None:
        """Wait for background commit delivery and repairs (tests, experiments, shutdown)."""
        while True:
            with self._bg_lock:
                fs = [f for f in self._bg if not f.done()]
            if not fs:
                return
            wait(fs, timeout=timeout)

    def _follow_up(self, cfuts, cert: CommitCertificate) -> None:
        d2, _ = wait(cfuts, timeout=self.timeout)
        acked = {cfuts[f] for f in d2 if f.exception() is None and f.result()}
        for vid in self.t.validator_ids:
            if vid not in acked:  # missed this or earlier commits: state transfer
                self.repair(vid, also_commit=cert)

    # ----------------------------------------------------------- recovery
    def repair(self, vid: str, also_commit: CommitCertificate | None = None) -> int:
        """Bring a lagging or restarted replica up to date.

        Commit certificates are copied from the most advanced reachable peer. They are
        self-authenticating (a quorum of validator signatures that the target re-checks),
        so a faulty peer can withhold blocks but cannot insert one. Revocation notices
        the replica may have missed are re-delivered first. A request that arrives while a
        repair of the same replica is running makes that repair run once more, so no block
        committed in the meantime is missed. Returns blocks appended."""
        with self._bg_lock:
            if vid in self._repairing:
                self._repair_again.add(vid)
                if also_commit is not None:
                    self._repair_extra.setdefault(vid, []).append(also_commit)
                return 0
            self._repairing.add(vid)
        total = 0
        try:
            while True:
                total += self._repair_once(vid, also_commit)
                with self._bg_lock:
                    if vid not in self._repair_again:
                        self._repairing.discard(vid)
                        return total
                    self._repair_again.discard(vid)
                    extra = self._repair_extra.pop(vid, [])
                also_commit = extra[-1] if extra else None
        except BaseException:
            with self._bg_lock:
                self._repairing.discard(vid)
                self._repair_again.discard(vid)
            raise

    def _repair_once(self, vid: str, also_commit: CommitCertificate | None) -> int:
        try:
            for n in self.notices:
                self.t.deliver_revocation(vid, n, self.timeout)
            h0 = self.t.height(vid, self.timeout)
            peers = []
            for p in self.t.validator_ids:
                if p == vid:
                    continue
                try:
                    peers.append((self.t.height(p, self.timeout), p))
                except Exception:
                    continue
            if peers:
                _, src = max(peers)
                have = {c.proposal.proposal_id for c in self.t.fetch_commits(vid, 0, self.timeout)}
                # replicas order blocks of *different* nodes differently, so compare by proposal id;
                # the source's order respects every node's version order
                for c in self.t.fetch_commits(src, 0, self.timeout):
                    if c.proposal.proposal_id not in have:
                        self.t.deliver_commit(vid, c, self.timeout)
            if also_commit is not None:
                self.t.deliver_commit(vid, also_commit, self.timeout)
            self.repairs += 1
            return self.t.height(vid, self.timeout) - h0
        except Exception:
            return 0

    def repair_lagging(self) -> dict[str, int]:
        """Synchronously repair replicas that recently rejected for being behind."""
        with self._bg_lock:
            vids, self._behind = list(self._behind), set()
        return {vid: self.repair(vid) for vid in vids}

    def repair_all(self) -> dict[str, int]:
        return {vid: self.repair(vid) for vid in self.t.validator_ids}

    def broadcast_revocation(self, notice: RevocationNotice) -> int:
        self.notices.append(notice)
        futs = [self.pool.submit(self.t.deliver_revocation, vid, notice, self.timeout) for vid in self.t.validator_ids]
        d, _ = wait(futs, timeout=self.timeout)
        return sum(1 for f in d if f.exception() is None and f.result())
