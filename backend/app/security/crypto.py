import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from typing import Any

_logger = logging.getLogger("live_security_guard.crypto")
_DEFAULT_DEV_SECRET = "live-security-guard-hackathon-2026-secret-key"

_env_mode = (
    (os.environ.get("LSG_ENV") or os.environ.get("ENVIRONMENT") or "development").strip().lower()
)
_raw_hmac_secret = os.environ.get("GUARD_HMAC_SECRET", "").strip()
_raw_worker_secret = os.environ.get("GUARD_WORKER_SECRET", "").strip()

_worker_only = os.environ.get("LSG_WORKER_PROCESS", "0").strip().lower() in {
    "1",
    "true",
    "yes",
}

if _env_mode == "production":
    if not _worker_only and (
        not _raw_hmac_secret
        or _raw_hmac_secret in (_DEFAULT_DEV_SECRET, "replace-with-strong-random-hmac-secret")
    ):
        raise RuntimeError("GUARD_HMAC_SECRET must be set to a strong unique secret in production.")
    if not _raw_worker_secret or _raw_worker_secret == "replace-with-gateway-worker-shared-secret":
        raise RuntimeError(
            "GUARD_WORKER_SECRET must be set to a strong unique secret in production."
        )
elif not _raw_hmac_secret and not _worker_only:
    _logger.warning(
        "GUARD_HMAC_SECRET not set; using local development key. "
        "Set GUARD_HMAC_SECRET before production deployment."
    )

# Secret key for HMAC signing (derived or from environment)
SECRET_KEY = (_raw_hmac_secret or _DEFAULT_DEV_SECRET).encode("utf-8")
WORKER_SECRET_KEY = (_raw_worker_secret or SECRET_KEY.decode("utf-8")).encode("utf-8")
OPERATOR_SECRET_KEY = (
    os.environ.get("LSG_OPERATOR_SECRET", "").strip().encode("utf-8") or SECRET_KEY
)


def create_operator_session_token(
    operator_id: str = "human_operator", ttl_seconds: int = 43200
) -> str:
    """Create an HMAC-SHA256 signed session token for control-plane operator actions."""
    expires_at = int(time.time()) + max(60, int(ttl_seconds))
    nonce = uuid.uuid4().hex[:12]
    payload = f"LSG_OP_V1:{operator_id}:{nonce}:{expires_at}"
    sig = hmac.new(OPERATOR_SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"LSG-OP-V1.{operator_id}.{nonce}.{expires_at}.{sig}"


def verify_operator_session_token(
    token: str | None, now_ts: int | None = None
) -> tuple[bool, str | None, str]:
    """Verify signed operator token using constant-time HMAC comparison."""
    if not token or not isinstance(token, str):
        return False, None, "OPERATOR_TOKEN_MISSING"
    parts = token.strip().split(".")
    if len(parts) != 5 or parts[0] != "LSG-OP-V1":
        return False, None, "OPERATOR_TOKEN_MALFORMED"
    _, op_id, nonce, exp_str, provided_sig = parts
    try:
        expires_at = int(exp_str)
    except ValueError:
        return False, None, "OPERATOR_TOKEN_MALFORMED"
    current_ts = int(now_ts if now_ts is not None else time.time())
    if current_ts > expires_at:
        return False, op_id, "OPERATOR_TOKEN_EXPIRED"
    payload = f"LSG_OP_V1:{op_id}:{nonce}:{expires_at}"
    expected_sig = hmac.new(
        OPERATOR_SECRET_KEY, payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        return False, op_id, "OPERATOR_TOKEN_INVALID"
    return True, op_id, "OPERATOR_VERIFIED"


def sha256_hash(data: str) -> str:
    """Compute SHA-256 hex digest of string data."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def compute_fingerprint(obj: Any) -> str:
    """Compute deterministic canonical SHA-256 fingerprint of JSON-serializable object."""
    if isinstance(obj, str):
        return sha256_hash(obj)
    canonical_json = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_hash(canonical_json)


def hmac_sign(message: str) -> str:
    """Generate HMAC-SHA256 signature for a message."""
    return hmac.new(SECRET_KEY, message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac(message: str, signature: str) -> bool:
    """Verify HMAC-SHA256 signature using constant-time comparison."""
    if not signature:
        return False
    expected = hmac_sign(message)
    return hmac.compare_digest(expected, signature)


def create_gateway_execution_ticket(action_id: str, action_fp: str) -> str:
    """Create a tamper-proof ticket granting guarded tools authorization to execute."""
    ticket_payload = f"GATEWAY_EXEC_AUTH:{action_id}:{action_fp}"
    return hmac_sign(ticket_payload)


def verify_gateway_execution_ticket(ticket: str, action_id: str, action_fp: str) -> bool:
    """Verify that a tool execution request originates exclusively from the authorized gateway."""
    if not ticket:
        return False
    ticket_payload = f"GATEWAY_EXEC_AUTH:{action_id}:{action_fp}"
    return verify_hmac(ticket_payload, ticket)


def create_bound_execution_ticket(
    action_id: str,
    action_fp: str,
    tool_id: str,
    operation: str,
    ttl_seconds: int = 30,
) -> str:
    """
    Mint a short-lived, single-use, tool-bound HMAC-SHA256 execution ticket
    used between the Security Gateway and the Protected Tool Worker.
    """
    nonce = uuid.uuid4().hex
    expires_at = int(time.time()) + max(1, int(ttl_seconds))
    msg = (
        f"LSG_EXEC_V2:{action_id}:{action_fp}:{tool_id.lower()}:"
        f"{operation.lower()}:{nonce}:{expires_at}"
    )
    sig = hmac.new(WORKER_SECRET_KEY, msg.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"LSG-TICKET-V2.{nonce}.{expires_at}.{sig}"


def verify_bound_execution_ticket(
    ticket: str | None,
    action_id: str,
    action_fp: str,
    tool_id: str,
    operation: str,
    now_ts: int | None = None,
) -> tuple[bool, str | None, str]:
    """
    Verify a V2 bound execution ticket.
    Returns (is_valid, nonce, reason_code).
    """
    if not ticket or not isinstance(ticket, str):
        return False, None, "GATEWAY_TICKET_MISSING"

    parts = ticket.split(".")
    if len(parts) != 4 or parts[0] != "LSG-TICKET-V2":
        return False, None, "GATEWAY_TICKET_MALFORMED"

    _, nonce, exp_str, provided_sig = parts
    try:
        expires_at = int(exp_str)
    except ValueError:
        return False, None, "GATEWAY_TICKET_MALFORMED"

    current_ts = int(now_ts if now_ts is not None else time.time())
    if current_ts > expires_at:
        return False, nonce, "GATEWAY_TICKET_EXPIRED"

    msg = (
        f"LSG_EXEC_V2:{action_id}:{action_fp}:{tool_id.lower()}:"
        f"{operation.lower()}:{nonce}:{expires_at}"
    )
    expected_sig = hmac.new(WORKER_SECRET_KEY, msg.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        return False, nonce, "GATEWAY_TICKET_INVALID_SIGNATURE"

    return True, nonce, "TICKET_VERIFIED"


def compute_audit_hash(prev_hash: str, payload_str: str) -> str:
    """Compute audit hash chain link: SHA-256(prev_hash + ':' + payload)."""
    return sha256_hash(f"{prev_hash}:{payload_str}")
