"""Thin agent client SDK for Interlock (imports only httpx and stdlib)."""
from __future__ import annotations

import functools
import inspect
import uuid
from typing import Any, Callable, Optional

import httpx


class InterlockUnavailable(Exception):
    """Raised when the Interlock gateway is unreachable or fails closed."""


class InterlockClient:
    """Thin HTTP client that routes all tool calls through the Interlock gateway."""

    def __init__(
        self,
        base_url: str,
        token: str,
        session_id: str,
        task: str,
        transport: Any = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session_id = session_id
        self.task = task
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {token}"},
            transport=transport,
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> InterlockClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def call(
        self,
        tool: str,
        args: Optional[dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        key = idempotency_key or f"idem_{uuid.uuid4().hex}"
        payload = {
            "session_id": self.session_id,
            "task": self.task,
            "tool": tool,
            "args": args if args is not None else {},
            "idempotency_key": key,
        }

        last_exc: Optional[Exception] = None
        for _ in range(2):
            try:
                resp = self._client.post("/v1/tool-calls", json=payload)
            except httpx.RequestError as exc:
                last_exc = exc
                continue

            if resp.status_code >= 500:
                last_exc = InterlockUnavailable(
                    f"Gateway returned server error {resp.status_code}"
                )
                continue

            resp.raise_for_status()
            return resp.json()

        raise InterlockUnavailable(f"Interlock gateway unreachable: {last_exc}") from last_exc

    def tool(self, tool_name: str) -> Callable[[Callable[..., Any]], Callable[..., dict[str, Any]]]:
        """Decorator that routes calls to the decorated stub through the gateway."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., dict[str, Any]]:
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
                bound = sig.bind(*args, **kwargs)
                call_args: dict[str, Any] = {}
                for param_name, value in bound.arguments.items():
                    param = sig.parameters[param_name]
                    if param.kind == inspect.Parameter.VAR_KEYWORD:
                        for k, v in value.items():
                            if v is not None:
                                call_args[k] = v
                    elif value is not None:
                        call_args[param_name] = value
                return self.call(tool_name, call_args)

            return wrapper

        return decorator
