"""Shared FastAPI dependencies, authentication guards, rate limiter, and singletons."""

from __future__ import annotations

import datetime
import hmac
import logging
import os
import threading
import time
from collections import deque
from typing import Annotated, Any

from fastapi import Cookie, Depends, File, Header, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.agents.agent_runtime import AgentRuntime
from app.database.connection import get_db
from app.document_processing.processor import DocumentProcessor
from app.gateway.service import global_security_gateway
from app.security.canonicalizer import safe_json_loads
from app.security.crypto import verify_operator_session_token

logger = logging.getLogger(__name__)

DEFAULT_DATA_CATEGORIES: tuple[str, ...] = (
    "ORDER_STATUS",
    "ORDER_SUMMARY",
    "CUSTOMER_IDENTITY",
)

global_doc_processor = DocumentProcessor()
global_agent_runtime = AgentRuntime(gateway=global_security_gateway)

_DEFAULT_AGENT_TOKENS: dict[str, str] = {
    "lsg-agent-alpha-token": "assistant_alpha",
    "lsg-agent-beta-token": "assistant_beta",
}
_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, Any] = {"raw": None, "parsed": dict(_DEFAULT_AGENT_TOKENS)}


def _is_production_env() -> bool:
    return (
        os.environ.get("LSG_ENV", "").strip().lower() == "production"
        or os.environ.get("ENVIRONMENT", "").strip().lower() == "production"
    )


def utc_now() -> datetime.datetime:
    """Return current UTC timestamp as naive UTC datetime matching SQLite columns."""
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


def _load_agent_tokens() -> dict[str, str]:
    env_json = os.environ.get("AGENT_AUTH_TOKENS")
    is_prod = _is_production_env()
    with _TOKEN_CACHE_LOCK:
        if env_json == _TOKEN_CACHE["raw"] and _TOKEN_CACHE.get("prod") == is_prod:
            return dict(_TOKEN_CACHE["parsed"])
        if env_json is not None and env_json.strip():
            loaded = safe_json_loads(env_json, None)
            parsed = {str(k): str(v) for k, v in loaded.items()} if isinstance(loaded, dict) else {}
        elif is_prod:
            parsed = {}
        else:
            parsed = dict(_DEFAULT_AGENT_TOKENS)
        _TOKEN_CACHE["raw"] = env_json
        _TOKEN_CACHE["prod"] = is_prod
        _TOKEN_CACHE["parsed"] = parsed
        return dict(parsed)


def _resolve_agent_token(token: str | None) -> str | None:
    if not token:
        return None
    registry = _load_agent_tokens()
    cleaned = token.strip()
    for valid_tok, agent_id in registry.items():
        if hmac.compare_digest(cleaned, valid_tok):
            return agent_id
    return None


class _SlidingRateLimiter:
    """Thread-safe per-client sliding window rate limiter with stale bucket pruning."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> None:
        raw_limit = os.environ.get("LSG_RATE_LIMIT_RPM", "120")
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = 120
        if limit <= 0:
            return
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if len(self._buckets) > 2048:
                stale_keys = [k for k, dq in self._buckets.items() if not dq or dq[-1] < cutoff]
                for sk in stale_keys:
                    self._buckets.pop(sk, None)
            q = self._buckets.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "reason_code": "RATE_LIMIT_EXCEEDED",
                        "message": (
                            f"Rate limit exceeded ({limit} requests/minute). Try again shortly."
                        ),
                    },
                )
            q.append(now)


_rate_limiter = _SlidingRateLimiter()


def enforce_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "local"
    _rate_limiter.check(f"{client_host}:{request.url.path}")


OptionalHeader = Annotated[str | None, Header()]
OptionalCookie = Annotated[str | None, Cookie()]
DbSession = Annotated[Session, Depends(get_db)]
UploadedDocument = Annotated[UploadFile, File(...)]


def resolve_optional_agent_header(x_agent_token: str | None) -> str | None:
    if x_agent_token:
        auth_agent = _resolve_agent_token(x_agent_token)
        if not auth_agent:
            raise HTTPException(
                status_code=401,
                detail={
                    "reason_code": "INVALID_AGENT_TOKEN",
                    "message": "Unrecognized X-Agent-Token credential.",
                },
            )
        return auth_agent
    if _is_production_env() or os.environ.get("LSG_REQUIRE_AGENT_AUTH", "0").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        raise HTTPException(
            status_code=401,
            detail={
                "reason_code": "AGENT_AUTH_REQUIRED",
                "message": "X-Agent-Token credential required.",
            },
        )
    return None


def require_control_plane_caller(
    x_principal_role: OptionalHeader = None,
    x_agent_token: OptionalHeader = None,
    x_operator_token: OptionalHeader = None,
    lsg_operator_session: OptionalCookie = None,
) -> str:
    """
    Prevent AI agent principals from invoking control-plane routes and enforce
    server-side signed operator session verification.
    """
    if x_agent_token or (x_principal_role and x_principal_role.strip().lower() == "agent"):
        raise HTTPException(
            status_code=403,
            detail={
                "reason_code": "AGENT_CONTROL_PLANE_FORBIDDEN",
                "message": (
                    "AI agents cannot invoke control-plane authorization, contract, "
                    "or approval endpoints."
                ),
            },
        )

    raw_op_cred = x_operator_token or lsg_operator_session
    if raw_op_cred:
        static_secret = os.environ.get("LSG_OPERATOR_SECRET", "").strip()
        if static_secret and hmac.compare_digest(raw_op_cred.strip(), static_secret):
            return "operator_static"
        ok, op_id, code = verify_operator_session_token(raw_op_cred)
        if not ok:
            raise HTTPException(
                status_code=401,
                detail={
                    "reason_code": code,
                    "message": "Invalid or expired operator credential.",
                },
            )
        return op_id or "human_operator"

    strict_mode = (
        os.environ.get("LSG_REQUIRE_OPERATOR_AUTH", "0").strip().lower() in {"1", "true", "yes"}
        or (os.environ.get("LSG_ENV") or os.environ.get("ENVIRONMENT") or "").strip().lower()
        == "production"
    )
    if strict_mode:
        raise HTTPException(
            status_code=401,
            detail={
                "reason_code": "OPERATOR_AUTH_REQUIRED",
                "message": (
                    "Verified operator credential (X-Operator-Token or signed session cookie) "
                    "required."
                ),
            },
        )
    return "local_operator"


def require_authenticated_agent(
    x_agent_token: OptionalHeader = None,
    x_agent_id: OptionalHeader = None,
) -> str:
    """Authenticate an AI agent caller and prevent identity spoofing."""
    agent_id = _resolve_agent_token(x_agent_token)
    if not agent_id:
        raise HTTPException(
            status_code=401,
            detail={
                "reason_code": "AGENT_AUTH_REQUIRED_OR_INVALID",
                "message": "Valid X-Agent-Token credential is required for agent gateway calls.",
            },
        )
    if x_agent_id and x_agent_id.strip() != agent_id:
        raise HTTPException(
            status_code=403,
            detail={
                "reason_code": "AGENT_IDENTITY_SPOOFING_REJECTED",
                "message": (
                    f"Header X-Agent-Id '{x_agent_id}' does not match authenticated token identity."
                ),
            },
        )
    return agent_id


AuthenticatedAgentId = Annotated[str, Depends(require_authenticated_agent)]
