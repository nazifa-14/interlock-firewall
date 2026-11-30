"""Interlock HTTP gateway service (separate process holding credentials and ledger)."""
from __future__ import annotations

import json
import os
import unicodedata
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator

from d1_policy import evaluate_policy
from d2_risk import score_risk
from d3_screen import screen_output
from ledger import Ledger
from pipeline import _run_d3_and_write, process_call
from policy import Policy, load_policy
from router import decide_route
from schemas import ActionRecord, ApprovalRecord, ToolCall
from tools import SandboxTools, ToolError


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)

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


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    reason: StrictStr = Field(min_length=1)

    @field_validator("reason")
    @classmethod
    def _reject_blank_reason(cls, value: str) -> str:
        if not value.strip() or _has_control_chars(value):
            raise ValueError("reason must be non-blank and free of control characters")
        return value.strip()


class QuarantineDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["release", "keep_blocked"]
    reason: StrictStr = Field(min_length=1)

    @field_validator("reason")
    @classmethod
    def _reject_blank_reason(cls, value: str) -> str:
        if not value.strip() or _has_control_chars(value):
            raise ValueError("reason must be non-blank and free of control characters")
        return value.strip()


class UndoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: StrictStr = Field(min_length=1)

    @field_validator("reason")
    @classmethod
    def _reject_blank_reason(cls, value: str) -> str:
        if not value.strip() or _has_control_chars(value):
            raise ValueError("reason must be non-blank and free of control characters")
        return value.strip()


class PlaygroundRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["tool_output", "tool_call"]
    tool: StrictStr = Field(min_length=1)
    output: Any = None
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: StrictStr = "playground"
    agent_id: StrictStr = "inbox_assistant"
    task: StrictStr = "playground"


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

    def _expire_stale_approvals() -> None:
        """Resolve any pending approvals past approval_timeout_seconds to deny."""
        timeout_s = policy.defaults.approval_timeout_seconds
        now = _utc_now()
        events = ledger.all_events()
        resolved_ids: set[str] = {
            ev["payload"]["approval_id"]
            for ev in events
            if ev["kind"] == "approval_resolved" and "approval_id" in ev["payload"]
        }
        for ev in events:
            if ev["kind"] != "approval_requested":
                continue
            apr_id = ev["payload"].get("approval_id")
            if not apr_id or apr_id in resolved_ids:
                continue
            created = datetime.fromisoformat(ev["ts"])
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if (now - created).total_seconds() > timeout_s:
                rec = ApprovalRecord(
                    approval_id=apr_id,
                    call_id=ev["call_id"],
                    reviewer="system",
                    decision="timeout",
                    reason="Approval timed out (default deny)",
                )
                ledger.append(
                    kind="approval_resolved",
                    call_id=ev["call_id"],
                    session_id=ev["session_id"],
                    idempotency_key=ev["idempotency_key"],
                    payload=rec.model_dump(mode="json"),
                )
                ledger.append(
                    kind="agent_response",
                    call_id=ev["call_id"],
                    session_id=ev["session_id"],
                    idempotency_key=ev["idempotency_key"],
                    payload={
                        "call_id": ev["call_id"],
                        "status": "denied",
                        "route": "block",
                        "reason_codes": ["approval_timeout"],
                        "result": None,
                        "approval_id": apr_id,
                    },
                )
                resolved_ids.add(apr_id)

    def _build_evidence(call_id: str, all_events: list[dict[str, Any]]) -> dict[str, Any]:
        call_evs = [e for e in all_events if e["call_id"] == call_id]
        received = next((e["payload"] for e in call_evs if e["kind"] == "call_received"), {})
        session_id = next((e["session_id"] for e in call_evs if e["session_id"]), "")
        d1 = next(
            (e["payload"] for e in call_evs if e["kind"] == "decision" and e["payload"].get("type") == "D1_policy"),
            None,
        )
        d2 = next(
            (e["payload"] for e in call_evs if e["kind"] == "decision" and e["payload"].get("type") == "D2_risk"),
            None,
        )
        d3 = next(
            (e["payload"] for e in call_evs if e["kind"] == "decision" and e["payload"].get("type") == "D3_injection"),
            None,
        )
        d4 = next(
            (e["payload"] for e in call_evs if e["kind"] == "decision" and e["payload"].get("type") == "D4_route"),
            None,
        )
        session_history = [
            {"ts": e["ts"], "kind": e["kind"], "call_id": e["call_id"], "tool": e["payload"].get("tool")}
            for e in all_events
            if e["session_id"] == session_id and e["kind"] in ("call_received", "session_flag", "approval_resolved")
        ]
        return {
            "tool": received.get("tool"),
            "args": received.get("args"),
            "agent_id": received.get("agent_id"),
            "d1": d1,
            "d2": d2,
            "d3": d3,
            "d4": d4,
            "session_history": session_history,
        }

    @fastapi_app.get("/v1/queue")
    def get_queue(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
        _require_reviewer(authorization)
        _expire_stale_approvals()
        all_events = ledger.all_events()
        resolved_aprs = {
            e["payload"]["approval_id"]
            for e in all_events
            if e["kind"] == "approval_resolved" and "approval_id" in e["payload"]
        }
        resolved_quars = {
            e["call_id"] for e in all_events if e["kind"] == "quarantine_resolved" and e["call_id"]
        }

        items: list[dict[str, Any]] = []
        for ev in all_events:
            if ev["kind"] == "approval_requested":
                apr_id = ev["payload"].get("approval_id")
                if apr_id and apr_id not in resolved_aprs:
                    items.append(
                        {
                            "item_type": "approval",
                            "id": apr_id,
                            "call_id": ev["call_id"],
                            "session_id": ev["session_id"],
                            "ts": ev["ts"],
                            "evidence": _build_evidence(ev["call_id"], all_events),
                        }
                    )
            elif (
                ev["kind"] == "decision"
                and ev["payload"].get("type") == "D3_injection"
                and ev["payload"].get("action") == "quarantine"
                and ev["call_id"]
                and ev["call_id"] not in resolved_quars
            ):
                items.append(
                    {
                        "item_type": "quarantine",
                        "id": ev["call_id"],
                        "call_id": ev["call_id"],
                        "session_id": ev["session_id"],
                        "ts": ev["ts"],
                        "evidence": _build_evidence(ev["call_id"], all_events),
                    }
                )
        return {"items": items}

    @fastapi_app.post("/v1/approvals/{approval_id}")
    def resolve_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> dict[str, Any]:
        reviewer = _require_reviewer(authorization)
        _expire_stale_approvals()
        all_events = ledger.all_events()
        req_ev = next(
            (
                e
                for e in all_events
                if e["kind"] == "approval_requested" and e["payload"].get("approval_id") == approval_id
            ),
            None,
        )
        if req_ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
        already = next(
            (
                e
                for e in all_events
                if e["kind"] == "approval_resolved" and e["payload"].get("approval_id") == approval_id
            ),
            None,
        )
        if already is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval already resolved ({already['payload'].get('decision')})",
            )

        call_id = req_ev["call_id"]
        session_id = req_ev["session_id"]
        ik = req_ev["idempotency_key"]
        rec = ApprovalRecord(
            approval_id=approval_id,
            call_id=call_id,
            reviewer=reviewer,
            decision=body.decision,
            reason=body.reason,
        )
        ledger.append(
            kind="approval_resolved",
            call_id=call_id,
            session_id=session_id,
            idempotency_key=ik,
            payload=rec.model_dump(mode="json"),
        )

        if body.decision == "reject":
            resp_payload = {
                "call_id": call_id,
                "status": "rejected",
                "route": "block",
                "reason_codes": ["reviewer_rejected"],
                "result": None,
                "approval_id": approval_id,
            }
            ledger.append(
                kind="agent_response",
                call_id=call_id,
                session_id=session_id,
                idempotency_key=ik,
                payload=resp_payload,
            )
            return resp_payload

        # Approve -> execute tool, write intent + result, screen with D3
        call_ev = next(
            (e for e in all_events if e["call_id"] == call_id and e["kind"] == "call_received"),
            None,
        )
        if call_ev is None:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Missing call_received")
        tool_name = call_ev["payload"]["tool"]
        tool_args = call_ev["payload"]["args"]

        ledger.append(
            kind="intent",
            call_id=call_id,
            session_id=session_id,
            idempotency_key=ik,
            payload={"tool": tool_name, "args": tool_args, "approved_by": reviewer},
        )
        try:
            raw_result = tools.execute(tool_name, tool_args)
        except Exception as exc:
            err_payload = {
                "status": "error",
                "result": None,
                "error": f"{type(exc).__name__}: {exc}",
                "route": "needs_approval",
                "reason_codes": ["approved_by_reviewer"],
            }
            ledger.append(
                kind="result",
                call_id=call_id,
                session_id=session_id,
                idempotency_key=ik,
                payload=err_payload,
            )
            resp_payload = {
                "call_id": call_id,
                "status": "error",
                "route": "needs_approval",
                "reason_codes": ["approved_by_reviewer"],
                "result": None,
                "approval_id": approval_id,
            }
            ledger.append(
                kind="agent_response",
                call_id=call_id,
                session_id=session_id,
                idempotency_key=ik,
                payload=resp_payload,
            )
            return resp_payload

        ledger.append(
            kind="result",
            call_id=call_id,
            session_id=session_id,
            idempotency_key=ik,
            payload={
                "status": "executed",
                "result": raw_result,
                "error": None,
                "route": "needs_approval",
                "reason_codes": ["approved_by_reviewer"],
            },
        )
        return _run_d3_and_write(
            call_id=call_id,
            session_id=session_id,
            idempotency_key=ik,
            tool=tool_name,
            raw_result=raw_result,
            route="needs_approval",
            reason_codes=["approved_by_reviewer"],
            policy=policy,
            ledger=ledger,
        )

    @fastapi_app.post("/v1/quarantines/{call_id}")
    def resolve_quarantine(
        call_id: str,
        body: QuarantineDecisionRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> dict[str, Any]:
        reviewer = _require_reviewer(authorization)
        events = ledger.events_for_call(call_id)
        d3_ev = next(
            (e for e in events if e["kind"] == "decision" and e["payload"].get("type") == "D3_injection"),
            None,
        )
        if d3_ev is None or d3_ev["payload"].get("action") != "quarantine":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Quarantined call not found")
        if any(e["kind"] == "quarantine_resolved" for e in events):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Quarantine already resolved")

        session_id = d3_ev["session_id"]
        ik = d3_ev["idempotency_key"]
        ledger.append(
            kind="quarantine_resolved",
            call_id=call_id,
            session_id=session_id,
            idempotency_key=ik,
            payload={"call_id": call_id, "reviewer": reviewer, "action": body.action, "reason": body.reason},
        )
        if body.action == "release":
            res_ev = next((e for e in events if e["kind"] == "result"), None)
            raw_res = res_ev["payload"].get("result") if res_ev else None
            return {"status": "released", "call_id": call_id, "result": raw_res}
        return {"status": "kept_blocked", "call_id": call_id}

    @fastapi_app.post("/v1/calls/{call_id}/undo")
    def undo_call(
        call_id: str,
        body: UndoRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> dict[str, Any]:
        reviewer = _require_reviewer(authorization)
        events = ledger.events_for_call(call_id)
        if not events:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Call not found")

        if any(e["kind"] == "undo" for e in events):
            return {"status": "already_undone", "call_id": call_id, "restored": False}

        call_ev = next((e for e in events if e["kind"] == "call_received"), None)
        res_ev = next((e for e in events if e["kind"] == "result"), None)
        if (
            call_ev is None
            or res_ev is None
            or call_ev["payload"].get("tool") != "write_file"
            or res_ev["payload"].get("status") != "executed"
        ):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Call is not reversible")

        res_data = res_ev["payload"].get("result") or {}
        path = res_data.get("path")
        snapshot_id = res_data.get("snapshot_id")
        if not path or not snapshot_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing snapshot metadata")

        try:
            tools.restore_snapshot(path, snapshot_id)
        except ToolError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        rec = ActionRecord(
            call_id=f"undo_{uuid.uuid4().hex[:10]}",
            executed=True,
            idempotency_key=f"undo_{call_id}",
            result_summary=f"Restored {path} from {snapshot_id}",
            snapshot_id=snapshot_id,
            undo_of=call_id,
        )
        payload = rec.model_dump(mode="json")
        payload["reviewer"] = reviewer
        payload["reason"] = body.reason
        ledger.append(
            kind="undo",
            call_id=call_id,
            session_id=call_ev["session_id"],
            idempotency_key=call_ev["idempotency_key"],
            payload=payload,
        )
        return {"status": "undone", "call_id": call_id, "path": path, "snapshot_id": snapshot_id, "restored": True}

    @fastapi_app.get("/v1/ledger")
    def get_ledger(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
        _require_reviewer(authorization)
        all_events = ledger.all_events()
        by_call: dict[str, list[dict[str, Any]]] = {}
        for ev in all_events:
            cid = ev.get("call_id")
            if cid:
                by_call.setdefault(cid, []).append(ev)

        calls: list[dict[str, Any]] = []
        for cid, evs in by_call.items():
            rec = next((e["payload"] for e in evs if e["kind"] == "call_received"), {})
            res_ev = next((e["payload"] for e in reversed(evs) if e["kind"] == "result"), None)
            resp_ev = next((e["payload"] for e in reversed(evs) if e["kind"] == "agent_response"), None)
            undo_ev = next((e["payload"] for e in evs if e["kind"] == "undo"), None)
            d1 = next((e["payload"] for e in evs if e["kind"] == "decision" and e["payload"].get("type") == "D1_policy"), None)
            d2 = next((e["payload"] for e in evs if e["kind"] == "decision" and e["payload"].get("type") == "D2_risk"), None)
            d3 = next((e["payload"] for e in evs if e["kind"] == "decision" and e["payload"].get("type") == "D3_injection"), None)
            d4 = next((e["payload"] for e in evs if e["kind"] == "decision" and e["payload"].get("type") == "D4_route"), None)
            snap_id = (res_ev or {}).get("result", {}).get("snapshot_id") if isinstance((res_ev or {}).get("result"), dict) else None
            reversible = (
                rec.get("tool") == "write_file"
                and (res_ev or {}).get("status") == "executed"
                and bool(snap_id)
            )
            calls.append(
                {
                    "call_id": cid,
                    "ts": evs[0]["ts"],
                    "session_id": evs[0]["session_id"],
                    "tool": rec.get("tool"),
                    "args": rec.get("args"),
                    "status": (resp_ev or res_ev or {}).get("status", "pending"),
                    "d1": d1,
                    "d2": d2,
                    "d3": d3,
                    "d4": d4,
                    "reversible": reversible,
                    "undone": undo_ev is not None,
                    "undo_reason": undo_ev.get("reason") if undo_ev else None,
                }
            )
        calls.reverse()
        return {"calls": calls}

    @fastapi_app.post("/v1/playground")
    def run_playground(
        body: PlaygroundRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> dict[str, Any]:
        _require_reviewer(authorization)
        pg_call_id = f"pg_{uuid.uuid4().hex[:10]}"
        if body.mode == "tool_output":
            d3 = screen_output(pg_call_id, body.tool, body.output, policy)
            return {"mode": "tool_output", "d3": d3.model_dump(mode="json")}

        call = ToolCall(
            call_id=pg_call_id,
            session_id=body.session_id,
            agent_id=body.agent_id,
            tool=body.tool,
            args=body.args,
            task=body.task,
        )
        ctx = ledger.derive_session_context(body.session_id)
        d1 = evaluate_policy(call, policy)
        d2 = score_risk(call, policy, ctx)
        d4 = decide_route(call.call_id, d1, d2, policy.model_dump())
        return {
            "mode": "tool_call",
            "d1": d1.model_dump(mode="json"),
            "d2": d2.model_dump(mode="json"),
            "d4": d4.model_dump(mode="json"),
        }

    return fastapi_app


_cached_app: Optional[FastAPI] = None


def __getattr__(name: str) -> Any:
    global _cached_app
    if name == "app":
        if _cached_app is None:
            _cached_app = create_app()
        return _cached_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
