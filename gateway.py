"""Interlock HTTP gateway service (separate process holding credentials and ledger)."""
from __future__ import annotations

import json
import os
import unicodedata
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator

from ledger import Ledger
from pipeline import process_call
from policy import Policy, load_policy
from schemas import ToolCall
from tools import SandboxTools

_MAX_REQUEST_BYTES = 2 * 1024 * 1024


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cc", "Zl", "Zp")
        for ch in value
    )


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    session_id: StrictStr = Field(min_length=1)
    task: StrictStr
    tool: StrictStr = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: StrictStr = Field(min_length=1)

    @field_validator("session_id", "idempotency_key", "tool")
    @classmethod
    def _reject_blank_or_control(cls, value: str) -> str:
        if not value.strip() or _has_control_chars(value):
            raise ValueError("Field must be non-blank and free of control characters")
        return value


def _parse_token_map(raw: Optional[str], env_name: str) -> dict[str, str]:
    if raw is None or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{env_name} must be valid JSON") from exc
    if not isinstance(parsed, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
    ):
        raise ValueError(f"{env_name} must be a JSON object mapping token strings to identities")
    return parsed


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
        )
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format",
        )
    return token.strip()


def create_app() -> FastAPI:
    """Build the Interlock FastAPI application; raises on invalid policy or startup config."""
    policy_path = os.environ.get("INTERLOCK_POLICY", "policy.yaml")
    db_path = os.environ.get("INTERLOCK_DB", "interlock.db")
    sandbox_path = os.environ.get("INTERLOCK_SANDBOX", "sandbox")
    agent_tokens = _parse_token_map(
        os.environ.get("INTERLOCK_AGENT_TOKENS"), "INTERLOCK_AGENT_TOKENS"
    )
    reviewer_tokens = _parse_token_map(
        os.environ.get("INTERLOCK_REVIEWER_TOKENS"), "INTERLOCK_REVIEWER_TOKENS"
    )
    tool_credential = os.environ.get("INTERLOCK_TOOL_CREDENTIAL")

    policy: Policy = load_policy(policy_path)

    if not tool_credential or not tool_credential.strip():
        raise RuntimeError("INTERLOCK_TOOL_CREDENTIAL must be set and non-empty")

    sandbox_dir = Path(sandbox_path)
    if not sandbox_dir.exists() or not sandbox_dir.is_dir():
        raise RuntimeError(f"Sandbox directory does not exist: {sandbox_dir}")

    ledger = Ledger(db_path)
    tools = SandboxTools(sandbox_dir, credential=tool_credential)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            ledger.close()

    fastapi_app = FastAPI(title="Interlock Gateway", lifespan=lifespan)

    @fastapi_app.middleware("http")
    async def _limit_request_size(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) > _MAX_REQUEST_BYTES:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Request body exceeds 2 MB limit"},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header"},
                )

        body = await request.body()
        if len(body) > _MAX_REQUEST_BYTES:
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": "Request body exceeds 2 MB limit"},
            )
        return await call_next(request)

    def _require_agent(authorization: Optional[str]) -> str:
        token = _extract_bearer_token(authorization)
        if token in agent_tokens:
            return agent_tokens[token]
        if token in reviewer_tokens:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Agent role required",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    def _require_reviewer(authorization: Optional[str]) -> str:
        token = _extract_bearer_token(authorization)
        if token in reviewer_tokens:
            return reviewer_tokens[token]
        if token in agent_tokens:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Reviewer role required",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    @fastapi_app.get("/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "policy_version": policy.version}

    @fastapi_app.post("/v1/tool-calls")
    def submit_tool_call(
        body: ToolCallRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> Any:
        agent_id = _require_agent(authorization)
        call = ToolCall(
            call_id=f"call_{uuid.uuid4().hex[:12]}",
            session_id=body.session_id,
            agent_id=agent_id,
            tool=body.tool,
            args=body.args,
            task=body.task,
        )
        resp = process_call(
            call=call,
            policy=policy,
            ledger=ledger,
            tools=tools,
            idempotency_key=body.idempotency_key,
        )
        if resp["status"] == "forbidden":
            return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=resp)
        if resp["status"] == "conflict":
            return JSONResponse(status_code=status.HTTP_409_CONFLICT, content=resp)
        return resp

    @fastapi_app.get("/v1/calls/{call_id}")
    def get_call_events(
        call_id: str,
        authorization: Optional[str] = Header(default=None),
    ) -> dict[str, Any]:
        _require_reviewer(authorization)
        events = ledger.events_for_call(call_id)
        return {"call_id": call_id, "events": events}

    return fastapi_app


_cached_app: Optional[FastAPI] = None


def __getattr__(name: str) -> Any:
    global _cached_app
    if name == "app":
        if _cached_app is None:
            _cached_app = create_app()
        return _cached_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
