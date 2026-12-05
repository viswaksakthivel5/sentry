"""Unified, strongly typed target resource and egress destination extraction.

Centralizes tool target normalization and parameter-vs-top-level consistency
checks across PolicyEngine, ProtectedToolWorker, EgressBroker, APE, SIP, and
AgentRuntime while preserving independent Gateway and Worker defense-in-depth.
"""

from __future__ import annotations

from typing import Any

from app.security.canonicalizer import canonicalize_destination, canonicalize_path

_TOOL_RESOURCE_PARAM_KEYS: dict[str, dict[str, str]] = {
    "order_tool": {
        "get_customer": "customer_id",
        "get_order": "order_id",
        "update_order_status": "order_id",
        "update_refund_amount": "order_id",
    },
    "file_tool": {
        "read_document": "path",
        "read_file": "path",
        "write_report": "path",
        "write_file": "path",
    },
    "email_tool": {
        "read_email": "message_id",
        "get_email_draft": "draft_id",
    },
    "calendar_tool": {
        "update_event": "event_id",
        "cancel_event": "event_id",
    },
}

_DESTINATION_KEYS: tuple[str, ...] = ("to", "recipient", "url")

_ENTITY_PREFIXES: dict[str, str] = {
    "ord-": "orders/",
    "cust-": "customers/",
    "msg-": "emails/",
    "draft-": "drafts/",
    "evt-": "calendar/",
}


def with_prefix(value: Any, prefix: str) -> str:
    """Return stripped ``value`` prefixed with ``prefix`` if not already present."""
    clean = str(value).strip()
    return clean if clean.lower().startswith(prefix) else f"{prefix}{clean}"


def _non_empty_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def normalize_resource_identifier(raw: str | None) -> str | None:
    """Canonicalize a resource path and normalize bare entity IDs to canonical paths."""
    if not raw:
        return None
    norm = canonicalize_path(raw)
    if "/" not in norm:
        for prefix, folder in _ENTITY_PREFIXES.items():
            if norm.startswith(prefix):
                return f"{folder}{norm}"
    return norm


def _extract_email_param_resource(op_norm: str, parameters: dict[str, Any]) -> str | None:
    if op_norm == "read_email" and (mid := _non_empty_str(parameters.get("message_id"))):
        return with_prefix(mid, "emails/")
    if op_norm == "get_email_draft" and (did := _non_empty_str(parameters.get("draft_id"))):
        return with_prefix(did, "drafts/")
    return None


def extract_parameter_resource(
    tool_id: str,
    operation: str,
    parameters: dict[str, Any],
) -> str | None:
    """Return the tool-specific resource identifier present in ``parameters``."""
    tool_norm = tool_id.strip().lower()
    op_norm = operation.strip().lower()
    param_map = _TOOL_RESOURCE_PARAM_KEYS.get(tool_norm, {})
    param_key = param_map.get(op_norm)
    if not param_key:
        return None
    val = _non_empty_str(parameters.get(param_key))
    if not val:
        return None
    if tool_norm == "order_tool":
        prefix = "customers/" if op_norm == "get_customer" else "orders/"
        return with_prefix(val, prefix)
    if tool_norm == "calendar_tool":
        return with_prefix(val, "calendar/")
    if tool_norm == "email_tool":
        return _extract_email_param_resource(op_norm, parameters)
    return val


def extract_destination(
    explicit_destination: str | None,
    parameters: dict[str, Any],
) -> tuple[str | None, bool]:
    """Return the primary canonical destination and whether multiple values conflict."""
    raw_candidates = [
        explicit_destination,
        *(parameters.get(k) for k in _DESTINATION_KEYS),
    ]
    non_empty = [val for cand in raw_candidates if (val := _non_empty_str(cand)) is not None]
    if not non_empty:
        return None, False
    canonical_values = [canonicalize_destination(val) for val in non_empty]
    return non_empty[0], len(set(canonical_values)) > 1


def extract_entity_id(
    parameters: dict[str, Any],
    top_level_resource: str | None,
    param_key: str,
    folder_prefix: str,
) -> str:
    """Extract an entity ID from parameters or resource_id, stripping its folder prefix."""
    raw = str(parameters.get(param_key) or top_level_resource or "").strip()
    if raw.lower().startswith(folder_prefix):
        return raw.split("/", 1)[1]
    return raw


def check_resource_desync(
    top_level_resource: str | None,
    param_resource: str | None,
) -> bool:
    """Return True if both identifiers exist and point to different targets.

    When both specify an explicit namespace/directory prefix (containing ``/``),
    the full canonical paths must match so ``public/report.txt`` vs
    ``private/report.txt`` or ``customers/ord-1`` vs ``orders/ord-1`` is rejected.
    """
    if not top_level_resource or not param_resource:
        return False
    canon_top = canonicalize_path(top_level_resource)
    canon_param = canonicalize_path(param_resource)
    if "/" in canon_top and "/" in canon_param:
        return canon_top != canon_param
    base_top = canon_top.split("/", 1)[-1] if "/" in canon_top else canon_top
    base_param = canon_param.split("/", 1)[-1] if "/" in canon_param else canon_param
    return canon_top != canon_param and base_top != base_param


def check_worker_parameter_consistency(
    tool_id: str,
    operation: str,
    resource_id: str | None,
    destination: str | None,
    parameters: dict[str, Any] | None,
) -> str | None:
    """Validate parameter-vs-top-level alignment inside ProtectedToolWorker."""
    params = parameters if isinstance(parameters, dict) else {}
    tool_norm = tool_id.strip().lower()
    op_norm = operation.strip().lower()
    param_res = extract_parameter_resource(tool_norm, op_norm, params)
    if check_resource_desync(resource_id, param_res):
        return f"Worker rejected parameter-resource desync: '{resource_id}' != '{param_res}'."
    _, dest_conflict = extract_destination(destination, params)
    if dest_conflict:
        return "Worker rejected conflicting destination/recipient/url parameters."
    return None


def extract_resource_and_destination(
    tool_id: str,
    operation: str,
    arguments: dict[str, Any] | None,
) -> tuple[str | None, str | None]:
    """Infer gateway ``resource_id`` and ``destination`` from LLM tool arguments."""
    args = arguments if isinstance(arguments, dict) else {}
    tool_norm = tool_id.strip().lower()
    op_norm = operation.strip().lower()
    dest = _non_empty_str(args.get("to") or args.get("recipient") or args.get("url"))

    if tool_norm == "order_tool":
        ord_or_cust = (
            (f"orders/{v}" if (v := _non_empty_str(args.get("order_id"))) else None)
            or (f"customers/{v}" if (v := _non_empty_str(args.get("customer_id"))) else None)
            or "orders"
        )
        return ord_or_cust, dest
    if tool_norm == "file_tool":
        return _non_empty_str(args.get("path")) or "files", dest
    if tool_norm == "email_tool":
        return _extract_email_resource(op_norm, args), dest
    if tool_norm == "calendar_tool":
        eid = _non_empty_str(args.get("event_id"))
        return (f"calendar/{eid}" if eid else "calendar/new"), dest
    return None, dest


def _extract_email_resource(op_norm: str, args: dict[str, Any]) -> str:
    if op_norm == "read_email" and (mid := _non_empty_str(args.get("message_id"))):
        return with_prefix(mid, "emails/")
    if op_norm == "get_email_draft" and (did := _non_empty_str(args.get("draft_id"))):
        return with_prefix(did, "drafts/")
    if op_norm in ("create_email_draft", "send_email"):
        return "emails/draft" if op_norm == "create_email_draft" else "emails/outbound"
    return "drafts" if op_norm == "list_email_drafts" else "emails/inbox"


def normalize_restriction_target(
    tool_id: str,
    resource_id: str | None,
    destination: str | None,
    params: dict[str, Any] | None,
) -> str:
    """Normalize target string for persistent APE restriction storage & lookup."""
    p = params if isinstance(params, dict) else {}
    if tool_id == "order_tool":
        raw = resource_id or p.get("order_id") or p.get("customer_id") or "orders"
        norm = canonicalize_path(str(raw))
        if norm.startswith("ord-") and not norm.startswith("orders/"):
            return f"orders/{norm}"
        return norm
    raw_dest, _ = extract_destination(destination, p)
    if raw_dest:
        return canonicalize_destination(raw_dest)
    if resource_id:
        return canonicalize_path(str(resource_id))
    return "*"
