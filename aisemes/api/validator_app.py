"""Validator service: one independent PoRA validator with its own ledger replica."""


import hmac
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException

from ..consensus.messages import CommitCertificate, ProposalBundle, RevocationNotice
from ..consensus.validator import Validator


def create_validator_app(v: Validator, token: str) -> FastAPI:
    if not token or len(token) < 16:
        raise ValueError("validator service requires a bearer token of at least 16 characters")
    app = FastAPI(title=f"AI-SEMES validator {v.id}", docs_url=None, redoc_url=None)

    def auth(authorization: Annotated[str | None, Header()] = None) -> None:
        if not authorization or not hmac.compare_digest(authorization, f"Bearer {token}"):
            raise HTTPException(401, "unauthorised")

    @app.get("/healthz")
    def health():
        return {"validator": v.id, "height": v.ledger.height, "head": v.ledger.head}

    @app.post("/api/v1/validator/vote")
    def vote(bundle: ProposalBundle, _: Annotated[None, Depends(auth)]):
        return v.vote(bundle).model_dump(mode="json")

    @app.post("/api/v1/validator/commit")
    def commit(cert: CommitCertificate, _: Annotated[None, Depends(auth)]):
        ok, why = v.commit(cert)
        return {"ok": ok, "reason": why, "height": v.ledger.height}

    @app.post("/api/v1/validator/revocations")
    def revocation(n: RevocationNotice, _: Annotated[None, Depends(auth)]):
        if not v.apply_revocation(n):
            raise HTTPException(400, "invalid revocation notice")
        return {"ok": True}

    @app.get("/api/v1/validator/commits")
    def commits(_: Annotated[None, Depends(auth)], start: int = 0):
        return {"height": v.ledger.height, "commits": v.ledger.commits(max(0, start))}

    @app.get("/api/v1/validator/ledger")
    def ledger(_: Annotated[None, Depends(auth)]):
        return {"height": v.ledger.height, "head": v.ledger.head,
                "nodes": {k: {"version": s[0], "ghv": s[1], "status": v.ledger.status.get(k)}
                          for k, s in v.ledger.state.items()},
                "equivocations": len(v.equivocations)}

    return app
