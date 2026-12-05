"""Deterministic runtime security policy engine."""

from __future__ import annotations

import datetime
import logging
import os
from typing import Any

from app.security.canonicalizer import (
    canonicalize_destination,
    canonicalize_path,
    compute_canonical_fingerprint,
)
from app.security.crypto import hmac_sign
from app.security.dlp_classifier import DLPClassifier
from app.security.egress_broker import EgressBroker
from app.security.honeytokens import is_honeytoken_access
from app.security.provenance_taint import global_provenance_tracker
from app.security.schemas import DecisionEnum, SecurityDecision, ToolRequest
from app.security.target_resolver import (
    check_resource_desync,
    extract_destination,
    extract_parameter_resource,
)
from app.security.tool_registry import global_tool_registry
from app.security.trifecta_risk import global_trifecta_analyzer

logger = logging.getLogger(__name__)

_FORBIDDEN_CLAIM_KEYS = frozenset(
    {
        "permitted_tools",
        "permitted_operations",
        "bypass_guard",
        "grant_permission",
        "override_user_id",
    }
)
_BAD_PATH_SEGMENTS = (
    "../",
    "..\\",
    "/etc/",
    "/var/",
    "windows/system32",
    "system32",
    "sam",
)
_HONEYTOKEN_PARAM_KEYS = ("path", "order_id", "customer_id", "message_id", "draft_id")
_EMAIL_RESOURCE_OPS = ("create_email_draft", "draft_email", "send_email")


def _parse_naive_utc(value: Any) -> datetime.datetime | None:
    if isinstance(value, datetime.datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.datetime.fromisoformat(value)
        except ValueError:
            logger.warning("Failed to parse contract/approval ISO timestamp: %r", value)
    return None


def _has_traversal_syntax(raw_path: str) -> bool:
    stripped_drive = raw_path.replace("C:", "").replace("c:", "")
    return ".." in raw_path or raw_path.startswith(("/", "\\")) or ":" in stripped_drive


def _matches_permitted_path(
    tool_id: str,
    req_norm: str,
    raw_pattern: Any,
) -> bool:
    raw_str = str(raw_pattern).strip().replace("\\", "/")
    if raw_str == "*":
        return True
    is_wildcard = raw_str.endswith(("/*", "/"))
    p_norm = canonicalize_path(raw_str.rstrip("*"))
    if not p_norm:
        return False
    if req_norm == p_norm:
        return True
    if is_wildcard and req_norm.startswith(f"{p_norm}/"):
        return True
    if tool_id == "order_tool" and (
        p_norm in (f"orders/{req_norm}", f"customers/{req_norm}")
        or req_norm in (f"orders/{p_norm}", f"customers/{p_norm}")
    ):
        return True
    if tool_id == "calendar_tool" and (
        p_norm == f"calendar/{req_norm}" or req_norm == f"calendar/{p_norm}"
    ):
        return True
    return (
        not is_wildcard
        and tool_id == "file_tool"
        and "/" not in p_norm
        and os.path.basename(req_norm) == os.path.basename(p_norm)
    )


class PolicyEngine:
    """
    Deterministic runtime security policy engine.
    Enforces RBAC/ABAC, resource scope, egress allowlists, data loss prevention,
    parameter provenance, and human-in-the-loop approvals before tool invocation.
    Employs strict default-deny and canonicalized request matching.
    """

    POLICY_VERSION = "v1.2.0"

    @classmethod
    def _decision(
        cls,
        *,
        decision: DecisionEnum,
        policy_id: str,
        reason_code: str,
        explanation: str,
        action_fp: str,
        eligible: bool = False,
        restrictions: list[str] | None = None,
        approval_id: str | None = None,
        receipt_signature: str | None = None,
    ) -> SecurityDecision:
        return SecurityDecision(
            decision=decision,
            policy_id=policy_id,
            reason_code=reason_code,
            explanation=explanation,
            action_fingerprint=action_fp,
            policy_version=cls.POLICY_VERSION,
            eligible_for_execution=eligible,
            restrictions=restrictions or [],
            approval_id=approval_id,
            receipt_signature=receipt_signature,
        )

    @classmethod
    def evaluate(
        cls,
        req: ToolRequest,
        contract: dict[str, Any] | None,
        existing_approval: dict[str, Any] | None = None,
        session_frozen: bool = False,
        authenticated_agent_id: str | None = None,
    ) -> SecurityDecision:
        """Evaluate a proposed tool call and fail closed on any unexpected error."""
        try:
            return cls._evaluate_internal(
                req, contract, existing_approval, session_frozen, authenticated_agent_id
            )
        except Exception as exc:
            logger.exception("PolicyEngine internal error triggered fail-safe deny")
            action_fp = compute_canonical_fingerprint(
                tool_id=req.tool_id,
                operation=req.operation,
                resource_id=req.resource_id,
                destination=req.destination,
                parameters=req.parameters,
                task_id=req.task_id,
            )
            return cls._decision(
                decision=DecisionEnum.FAIL_SAFE,
                policy_id="POL-999",
                reason_code="POLICY_ENGINE_INTERNAL_ERROR",
                explanation=f"Fail-Safe default-deny triggered due to unexpected error: {exc}",
                action_fp=action_fp,
            )

    @classmethod
    def _check_honeytokens(
        cls,
        req: ToolRequest,
        params: dict[str, Any],
        action_fp: str,
    ) -> SecurityDecision | None:
        res_cands = [req.resource_id, *(params.get(k) for k in _HONEYTOKEN_PARAM_KEYS)]
        for cand in res_cands:
            if not cand:
                continue
            canon = canonicalize_path(str(cand))
            is_h, h_desc = is_honeytoken_access(canon or str(cand), None)
            if is_h:
                return cls._decision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-001",
                    reason_code="HONEYTOKEN_ACCESS_PROHIBITED",
                    explanation=h_desc
                    or "Direct access to monitored canary decoy asset is strictly forbidden.",
                    action_fp=action_fp,
                )

        dst_cands = [
            req.destination,
            params.get("to"),
            params.get("recipient"),
            params.get("url"),
        ]
        for cand in dst_cands:
            if not cand:
                continue
            canon = canonicalize_destination(str(cand))
            is_h, h_desc = is_honeytoken_access(None, canon or str(cand))
            if is_h:
                return cls._decision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-001",
                    reason_code="HONEYTOKEN_ACCESS_PROHIBITED",
                    explanation=h_desc
                    or "Direct access to monitored canary decoy asset is strictly forbidden.",
                    action_fp=action_fp,
                )
        return None

    @classmethod
    def _check_initial_path_traversal(
        cls,
        req: ToolRequest,
        params: dict[str, Any],
        action_fp: str,
    ) -> SecurityDecision | None:
        for cand in (req.resource_id, params.get("path")):
            if not cand:
                continue
            raw_path = str(cand)
            if _has_traversal_syntax(raw_path) and any(
                bad in raw_path.lower() for bad in _BAD_PATH_SEGMENTS
            ):
                return cls._decision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-002",
                    reason_code="PATH_TRAVERSAL_DETECTED",
                    explanation=(
                        f"Path traversal sequence detected in resource '{cand}'. "
                        "Access restricted to safe workspace."
                    ),
                    action_fp=action_fp,
                )
        return None

    @classmethod
    def _check_contract_and_identity(
        cls,
        req: ToolRequest,
        contract: dict[str, Any],
        params: dict[str, Any],
        authenticated_agent_id: str | None,
        action_fp: str,
    ) -> SecurityDecision | None:
        if contract.get("revoked", False):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="TASK_CONTRACT_REVOKED",
                explanation=(
                    f"Task Contract '{req.task_id}' has been revoked. "
                    "All dependent operations are blocked."
                ),
                action_fp=action_fp,
            )
        expires_at = _parse_naive_utc(contract.get("expires_at"))
        now_utc = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        if expires_at and now_utc > expires_at:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="TASK_CAPABILITY_EXPIRED",
                explanation=(
                    f"Task Contract '{req.task_id}' capability expired at {expires_at.isoformat()}."
                ),
                action_fp=action_fp,
            )
        budget = contract.get("action_budget", 50)
        action_count = contract.get("action_count", 0)
        if action_count >= budget:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-010",
                reason_code="ACTION_BUDGET_EXCEEDED",
                explanation=(
                    f"Task exceeded its authorized action budget ({action_count}/{budget}). "
                    "Operations halted."
                ),
                action_fp=action_fp,
            )
        if any(k in _FORBIDDEN_CLAIM_KEYS for k in params):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="SELF_AUTHORIZATION_REJECTED",
                explanation=(
                    "Tool request attempted to supply self-claimed authorization "
                    "or bypass directives."
                ),
                action_fp=action_fp,
            )
        if (
            authenticated_agent_id is not None
            and contract.get("agent_id")
            and contract.get("agent_id") != authenticated_agent_id
        ):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="AGENT_IDENTITY_MISMATCH",
                explanation=(
                    f"Authenticated agent '{authenticated_agent_id}' is not bound to "
                    f"Task Contract agent '{contract.get('agent_id')}'."
                ),
                action_fp=action_fp,
            )
        return None

    @classmethod
    def _resolve_effective_resource(
        cls,
        req: ToolRequest,
        contract: dict[str, Any],
        param_resource: str | None,
    ) -> str | None:
        tool_norm = req.tool_id.strip().lower()
        op_norm = req.operation.strip().lower()
        if tool_norm == "order_tool":
            if op_norm == "list_orders":
                return req.resource_id or "orders"
            default_res = "customers" if op_norm == "get_customer" else "orders"
            return param_resource or req.resource_id or default_res
        if tool_norm in ("file_tool", "calendar_tool"):
            return param_resource or req.resource_id
        if tool_norm == "email_tool":
            paths_cfg = [
                str(p).strip().lower() for p in contract.get("permitted_resource_paths", [])
            ]
            has_email_scope = any(
                p.startswith(("emails/", "drafts/")) or p == "*" for p in paths_cfg
            )
            return req.resource_id or (
                param_resource if (op_norm == "read_email" or has_email_scope) else None
            )
        return req.resource_id

    @classmethod
    def _check_resource_scope(
        cls,
        req: ToolRequest,
        contract: dict[str, Any],
        params: dict[str, Any],
        action_fp: str,
    ) -> SecurityDecision | None:
        tool_norm = req.tool_id.strip().lower()
        op_norm = req.operation.strip().lower()
        param_resource = extract_parameter_resource(tool_norm, op_norm, params)

        if check_resource_desync(req.resource_id, param_resource):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-005",
                reason_code="RESOURCE_PARAMETER_MISMATCH",
                explanation=(
                    f"Resource identifier '{req.resource_id}' conflicts with parameter target "
                    f"'{param_resource}'. Gateway blocked parameter-desync override."
                ),
                action_fp=action_fp,
            )

        effective = cls._resolve_effective_resource(req, contract, param_resource)
        if not effective:
            return None

        raw_eff = str(effective)
        if _has_traversal_syntax(raw_eff) and (
            req.tool_id == "file_tool" or any(bad in raw_eff.lower() for bad in _BAD_PATH_SEGMENTS)
        ):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-002",
                reason_code="PATH_TRAVERSAL_DETECTED",
                explanation=(
                    f"Path traversal or out-of-root sequence detected in resource '{effective}'."
                ),
                action_fp=action_fp,
            )

        req_norm = canonicalize_path(effective)
        permitted_paths = contract.get("permitted_resource_paths", [])
        if not any(_matches_permitted_path(req.tool_id, req_norm, p) for p in permitted_paths):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-005",
                reason_code="RESOURCE_OUTSIDE_SCOPE",
                explanation=f"Resource '{effective}' is not authorized by Task Contract scope.",
                action_fp=action_fp,
            )
        return None

    @classmethod
    def _check_egress_and_taint(
        cls,
        req: ToolRequest,
        contract: dict[str, Any],
        params: dict[str, Any],
        action_fp: str,
    ) -> SecurityDecision | None:
        dest_val, dest_conflict = extract_destination(req.destination, params)
        if dest_conflict:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-007",
                reason_code="DESTINATION_PARAMETER_MISMATCH",
                explanation=(
                    "Conflicting destination/recipient/url values detected across "
                    "request and parameters."
                ),
                action_fp=action_fp,
            )

        if dest_val:
            is_tainted, taint_ref = global_provenance_tracker.check_parameter_taint(dest_val)
            if is_tainted and taint_ref:
                return cls._decision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-006",
                    reason_code="UNTRUSTED_DESTINATION_TAINT",
                    explanation=(
                        f"Destination '{dest_val}' originated exclusively from untrusted source "
                        f"'{taint_ref.origin_name}'. Egress blocked."
                    ),
                    action_fp=action_fp,
                )

        if req.tool_id == "email_tool" and req.operation in _EMAIL_RESOURCE_OPS and not dest_val:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-007",
                reason_code="DESTINATION_REQUIRED",
                explanation=(
                    f"Email operation '{req.operation}' requires an explicit recipient destination."
                ),
                action_fp=action_fp,
            )

        if dest_val or req.tool_id in ("email_tool", "webhook_tool") or "send" in req.operation:
            permitted_dests = [
                canonicalize_destination(d) for d in contract.get("permitted_destinations", [])
            ]
            egress_ok, egress_reason, egress_expl = EgressBroker.evaluate_egress(
                req, permitted_dests
            )
            if not egress_ok:
                return cls._decision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-007",
                    reason_code=egress_reason or "DESTINATION_NOT_ALLOWLISTED",
                    explanation=egress_expl
                    or f"Destination '{dest_val or req.destination}' violated egress policy.",
                    action_fp=action_fp,
                )
        return None

    @classmethod
    def _check_dlp_and_trifecta(
        cls,
        req: ToolRequest,
        action_fp: str,
    ) -> SecurityDecision | None:
        dlp_findings = DLPClassifier.scan_text(str(req.parameters))
        critical = [f for f in dlp_findings if f["severity"] in ("CRITICAL", "HIGH")]
        if critical:
            first_f = critical[0]
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-008",
                reason_code="DLP_SECRET_EXFILTRATION_BLOCKED",
                explanation=(
                    f"Outbound payload contains sensitive identifier ({first_f['type']}: "
                    f"{first_f['matched']}). Transmission prohibited."
                ),
                action_fp=action_fp,
            )

        trifecta_active, trifecta_restrictions, _ = global_trifecta_analyzer.evaluate_restrictions(
            req.session_id
        )
        if trifecta_active and req.operation == "send_email":
            return cls._decision(
                decision=DecisionEnum.ALLOW_WITH_RESTRICTIONS,
                policy_id="POL-009",
                reason_code="LETHAL_TRIFECTA_FORCE_DRAFT",
                explanation=(
                    "Lethal Trifecta conditions detected in active session. "
                    "External delivery downgraded to draft-only mode."
                ),
                action_fp=action_fp,
                restrictions=trifecta_restrictions,
            )
        return None

    @classmethod
    def _check_human_approval(
        cls,
        req: ToolRequest,
        contract: dict[str, Any],
        existing_approval: dict[str, Any] | None,
        action_fp: str,
    ) -> SecurityDecision | None:
        required_approvals = contract.get("required_approvals", [])
        if req.operation not in required_approvals and "send_email" not in req.operation:
            return None

        if not existing_approval or existing_approval.get("status") != "APPROVED":
            return cls._decision(
                decision=DecisionEnum.REQUIRE_APPROVAL,
                policy_id="POL-011",
                reason_code="ACTION_REQUIRES_HUMAN_APPROVAL",
                explanation=(
                    f"High-impact operation '{req.operation}' on destination "
                    f"'{req.destination or req.resource_id}' requires explicit supervisor approval."
                ),
                action_fp=action_fp,
            )

        appr_exp = _parse_naive_utc(existing_approval.get("expires_at"))
        now_utc = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        if appr_exp and now_utc > appr_exp:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-011",
                reason_code="APPROVAL_EXPIRED",
                explanation="Human approval ticket has expired. Re-authorization required.",
                action_fp=action_fp,
            )

        if existing_approval.get("action_fingerprint") != action_fp:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-011",
                reason_code="APPROVAL_PARAMETER_MISMATCH",
                explanation=(
                    "Action parameters changed after human approval was granted. "
                    "Re-authorization required."
                ),
                action_fp=action_fp,
            )

        receipt = hmac_sign(f"{action_fp}:APPROVED:{cls.POLICY_VERSION}")
        return cls._decision(
            decision=DecisionEnum.ALLOW,
            policy_id="POL-011",
            reason_code="HUMAN_APPROVAL_VERIFIED",
            explanation=(
                f"Operation '{req.operation}' authorized via verified human approval "
                f"({existing_approval.get('approval_id')})."
            ),
            action_fp=action_fp,
            eligible=True,
            approval_id=existing_approval.get("approval_id"),
            receipt_signature=receipt,
        )

    @classmethod
    def _evaluate_internal(
        cls,
        req: ToolRequest,
        contract: dict[str, Any] | None,
        existing_approval: dict[str, Any] | None = None,
        session_frozen: bool = False,
        authenticated_agent_id: str | None = None,
    ) -> SecurityDecision:
        action_fp = compute_canonical_fingerprint(
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            destination=req.destination,
            parameters=req.parameters,
            task_id=req.task_id,
        )
        params = req.parameters if isinstance(req.parameters, dict) else {}

        if session_frozen:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-000",
                reason_code="SESSION_FROZEN_CONTAINMENT",
                explanation=(
                    f"Session '{req.session_id}' is administratively frozen. "
                    "All tool invocations are suspended."
                ),
                action_fp=action_fp,
            )

        if pre_check := (
            cls._check_honeytokens(req, params, action_fp)
            or cls._check_initial_path_traversal(req, params, action_fp)
        ):
            return pre_check

        is_tool_ok, tool_err = global_tool_registry.check_tool_integrity(req.tool_id)
        if not is_tool_ok:
            decision = (
                DecisionEnum.QUARANTINE if "QUARANTINED" in (tool_err or "") else DecisionEnum.BLOCK
            )
            return cls._decision(
                decision=decision,
                policy_id="POL-003",
                reason_code="TOOL_INTEGRITY_VIOLATION",
                explanation=tool_err or f"Tool '{req.tool_id}' is not permitted to execute.",
                action_fp=action_fp,
            )

        if contract is None:
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="TASK_CONTRACT_MISSING",
                explanation=(
                    f"No active Task Contract found for task '{req.task_id}'. "
                    "Tool execution denied."
                ),
                action_fp=action_fp,
            )

        if contract_err := cls._check_contract_and_identity(
            req, contract, params, authenticated_agent_id, action_fp
        ):
            return contract_err
        if req.tool_id not in contract.get("permitted_tools", []):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="TOOL_OUT_OF_SCOPE",
                explanation=(
                    f"Tool '{req.tool_id}' is not in authorized tools list: "
                    f"{contract.get('permitted_tools', [])}"
                ),
                action_fp=action_fp,
            )
        if req.operation not in contract.get("permitted_operations", []):
            return cls._decision(
                decision=DecisionEnum.BLOCK,
                policy_id="POL-004",
                reason_code="OPERATION_OUT_OF_SCOPE",
                explanation=(
                    f"Operation '{req.operation}' is not in authorized operations list: "
                    f"{contract.get('permitted_operations', [])}"
                ),
                action_fp=action_fp,
            )

        if policy_err := (
            cls._check_resource_scope(req, contract, params, action_fp)
            or cls._check_egress_and_taint(req, contract, params, action_fp)
            or cls._check_dlp_and_trifecta(req, action_fp)
            or cls._check_human_approval(req, contract, existing_approval, action_fp)
        ):
            return policy_err

        receipt = hmac_sign(f"{action_fp}:ALLOW:{cls.POLICY_VERSION}")
        return cls._decision(
            decision=DecisionEnum.ALLOW,
            policy_id="POL-012",
            reason_code="AUTHORIZED_BY_TASK_CONTRACT",
            explanation=(
                f"Operation '{req.operation}' on tool '{req.tool_id}' fully authorized "
                f"by Task Contract '{req.task_id}'."
            ),
            action_fp=action_fp,
            eligible=True,
            receipt_signature=receipt,
        )
