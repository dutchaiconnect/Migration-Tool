"""Machine API used only by data-plane agents (outbound polling). JSON in, JSON out."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from . import jobs
from .db import get_db
from .deps import client_ip, rate_limit, TooManyRequests
from .models import Agent
from .users import ServiceError

router = APIRouter(prefix="/agent/v1", tags=["agent"])


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def agent_auth(request: Request, authorization: str | None = Header(default=None),
               db: Session = Depends(get_db)) -> Agent:
    agent = jobs.authenticate_agent(db, _bearer(authorization))
    if agent is None:
        raise HTTPException(status_code=401, detail="invalid agent credentials")
    return agent


def _err(e: ServiceError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.message)


async def _json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="invalid JSON")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON object expected")
    return body


@router.get("/pubkey")
def pubkey():
    """The agent pins the fingerprint printed in the admin console, not whatever this returns."""
    return jobs.public_key_info()


@router.post("/register")
async def register(request: Request, db: Session = Depends(get_db)):
    try:
        rate_limit(request, "agent-register", 10, 60)
    except TooManyRequests:
        raise HTTPException(status_code=429, detail="slow down")
    body = await _json(request)
    try:
        agent, key = jobs.register_agent(db, str(body.get("token", "")), body.get("profiles"),
                                         body.get("version"), body.get("host"), client_ip(request))
    except ServiceError as e:
        raise _err(e)
    return {"agent_id": agent.id, "agent_key": key, **jobs.public_key_info()}


@router.post("/poll")
async def poll(request: Request, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    body = await _json(request)
    return jobs.poll(db, agent, body.get("profiles"), body.get("version"))


@router.post("/jobs/{job_id}/discovery")
async def discovery(job_id: str, request: Request, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    body = await _json(request)
    try:
        job = jobs.submit_discovery(db, agent, job_id, body, client_ip(request))
    except ServiceError as e:
        raise _err(e)
    return {"status": job.status}


@router.post("/jobs/{job_id}/progress")
async def progress(job_id: str, request: Request, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    body = await _json(request)
    try:
        return jobs.submit_progress(db, agent, job_id, body)
    except ServiceError as e:
        raise _err(e)


@router.post("/jobs/{job_id}/result")
async def result(job_id: str, request: Request, agent: Agent = Depends(agent_auth), db: Session = Depends(get_db)):
    body = await _json(request)
    try:
        job = jobs.submit_result(db, agent, job_id, body, client_ip(request))
    except ServiceError as e:
        raise _err(e)
    return {"status": job.status}
