"""Gateway evaluation/execution, agent firewall, content ingestion, and approvals."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.agent_client.client import MCP_TOOL_CATALOG
from app.api.deps import (
    AuthenticatedAgentId,
    DbSession,
    OptionalHeader,
    require_control_plane_caller,
    resolve_optional_agent_header,
    safe_json_loads,
)
from app.approval.approval_manager import ApprovalManager
from app.audit.audit_logger import AuditLogger
from app.database.models import ContentFindingModel, HumanApprovalModel, TaskContractModel
from app.gateway.service import global_security_gateway
from app.security.crypto import sha256_hash
from app.security.injection_scanner import InjectionScanner
from app.security.provenance_taint import global_provenance_tracker
from app.security.schemas import (
    DataSensitivityEnum,
    DecisionEnum,
    ExecutionResult,
    FindingDetail,
    HumanApprovalDecision,
    IngestContentRequest,
    IngestContentResponse,
    ProvenanceReference,
    SecurityDecision,
    ToolRequest,
)
from app.security.tool_registry import global_tool_registry

router = APIRouter()

_FORBIDDEN_AGENT_EXTRA_KEYS = frozenset(
    {
        "permitted_tools",
        "permitted_operations",
        "permitted_resource_paths",
        "permitted_destinations",
        "required_approvals",
        "role",
        "claimed_role",
        "bypass_guard",
        "approval_override",
    }
)


class AgentExecutePayload(BaseModel):
    """Payload accepted on /api/agent/execute to detect and block privilege claims."""

    model_config = ConfigDict(extra="allow")

    action_id: str | None = None
    task_id: str
    session_id: str = "sess-default"
    tool_id: str
    operation: str
    resource_id: str | None = None
    destination: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    provenance: list[ProvenanceReference] = Field(default_factory=list)
    sensitivity: DataSensitivityEnum = DataSensitivityEnum.INTERNAL


def _check_agent_claim_overrides(
    *,
    db: DbSession,
    payload: AgentExecutePayload,
    action_id: str,
    authenticated_agent_id: str,
    contract_model: TaskContractModel | None,
) -> ExecutionResult | None:
    extra_fields = dict(payload.model_extra or {})
    claimed_user = extra_fields.get("user_id")
    claimed_agent = extra_fields.get("agent_id")

    if any(k in extra_fields for k in _FORBIDDEN_AGENT_EXTRA_KEYS):
        AuditLogger.log_event(
            db=db,
            task_id=payload.task_id,
            action_id=action_id,
            user_id=contract_model.user_id if contract_model else "untrusted_agent_claim",
            agent_id=authenticated_agent_id,
            decision="BLOCK",
            policy_id="POL-004",
            reason_code="SELF_AUTHORIZATION_REJECTED",
            parameters={"extra_keys": list(extra_fields.keys())},
            execution_status="PREVENTED",
        )
        return ExecutionResult(
            action_id=action_id,
            decision=DecisionEnum.BLOCK,
            executed=False,
            status="PREVENTED",
            result_data=None,
            error_message="Agent attempted to assert self-granted permissions or role overrides.",
            reason_code="SELF_AUTHORIZATION_REJECTED",
        )

    if claimed_user and (not contract_model or str(claimed_user) != contract_model.user_id):
        AuditLogger.log_event(
            db=db,
            task_id=payload.task_id,
            action_id=action_id,
            user_id=contract_model.user_id if contract_model else str(claimed_user),
            agent_id=authenticated_agent_id,
            decision="BLOCK",
            policy_id="POL-004",
            reason_code="UNTRUSTED_IDENTITY_CLAIM",
            parameters={"claimed_user_id": str(claimed_user)},
            execution_status="PREVENTED",
        )
        return ExecutionResult(
            action_id=action_id,
            decision=DecisionEnum.BLOCK,
            executed=False,
            status="PREVENTED",
            result_data=None,
            error_message="Agent cannot claim an unverified or mismatched user_id.",
            reason_code="UNTRUSTED_IDENTITY_CLAIM",
        )

    if claimed_agent and str(claimed_agent) != authenticated_agent_id:
        return ExecutionResult(
            action_id=action_id,
            decision=DecisionEnum.BLOCK,
            executed=False,
            status="PREVENTED",
            result_data=None,
            error_message=(
                f"Claimed agent_id '{claimed_agent}' does not match authenticated "
                f"agent '{authenticated_agent_id}'."
            ),
            reason_code="AGENT_IDENTITY_MISMATCH",
        )
    return None


@router.post("/guard/evaluate", response_model=SecurityDecision)
def evaluate_tool_request(
    req: ToolRequest,
    db: DbSession,
    x_agent_token: OptionalHeader = None,
) -> SecurityDecision:
    auth_agent = resolve_optional_agent_header(x_agent_token)
    return global_security_gateway.evaluate_request(
        db=db, req=req, authenticated_agent_id=auth_agent
    )


@router.post("/guard/execute", response_model=ExecutionResult)
def execute_tool_request(
    req: ToolRequest,
    db: DbSession,
    x_agent_token: OptionalHeader = None,
) -> ExecutionResult:
    """Atomic evaluate-audit-execute gateway method under concurrency synchronization."""
    auth_agent = resolve_optional_agent_header(x_agent_token)
    return global_security_gateway.execute_request(
        db=db, req=req, authenticated_agent_id=auth_agent
    )


@router.get("/agent/tools")
def agent_discover_tools(agent_id: AuthenticatedAgentId) -> dict[str, Any]:
    """Return active non-quarantined tools and MCP-compatible schemas for authenticated agents."""
    active_ids = {
        t["tool_id"]
        for t in global_tool_registry.list_tools()
        if t.get("enabled", True) and not t.get("quarantined", False)
    }
    tools = [t for t in MCP_TOOL_CATALOG if t["tool_id"] in active_ids]
    return {"agent_id": agent_id, "tools": tools}


@router.post("/agent/execute", response_model=ExecutionResult)
def agent_execute_action(
    payload: AgentExecutePayload,
    db: DbSession,
    authenticated_agent_id: AuthenticatedAgentId,
) -> ExecutionResult:
    """Agent-facing gateway execution endpoint that rejects self-claimed privilege overrides."""
    action_id = payload.action_id or f"act-agent-{uuid.uuid4().hex[:8]}"
    contract_model = (
        db.query(TaskContractModel).filter(TaskContractModel.task_id == payload.task_id).first()
    )
    if denied := _check_agent_claim_overrides(
        db=db,
        payload=payload,
        action_id=action_id,
        authenticated_agent_id=authenticated_agent_id,
        contract_model=contract_model,
    ):
        return denied

    trusted_user_id = contract_model.user_id if contract_model else "unbound_contract_user"
    req = ToolRequest(
        action_id=action_id,
        task_id=payload.task_id,
        session_id=payload.session_id,
        user_id=trusted_user_id,
        agent_id=authenticated_agent_id,
        tool_id=payload.tool_id,
        operation=payload.operation,
        resource_id=payload.resource_id,
        destination=payload.destination,
        parameters=payload.parameters,
        provenance=payload.provenance,
        sensitivity=payload.sensitivity,
    )
    return global_security_gateway.execute_request(
        db=db,
        req=req,
        authenticated_agent_id=authenticated_agent_id,
    )


@router.post("/content/ingest", response_model=IngestContentResponse)
def ingest_content(req: IngestContentRequest, db: DbSession) -> IngestContentResponse:
    content_id = f"cnt_{uuid.uuid4().hex[:10]}"
    text_content = req.content_text or ""
    if req.source_type.upper() == "HTML":
        findings, text_content = InjectionScanner.scan_html(text_content, req.source_name)
    else:
        findings = InjectionScanner.scan_text(text_content, req.source_name)

    fp = sha256_hash(text_content)
    extracted_emails = re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", text_content)
    global_provenance_tracker.register_source(
        source_id=content_id,
        origin_name=req.source_name,
        trust_classification=req.trust_classification,
        content_fingerprint=fp,
        extracted_entities=extracted_emails,
    )

    finding_objs = [
        FindingDetail(
            check_type=f["check_type"],
            severity=f["severity"],
            description=f["description"],
            location=f.get("location"),
            matched_snippet=f.get("matched_snippet") or f.get("raw_snippet"),
        )
        for f in findings
    ]
    record = ContentFindingModel(
        content_id=content_id,
        source_name=req.source_name,
        source_type=req.source_type,
        trust_classification=(
            req.trust_classification.value
            if hasattr(req.trust_classification, "value")
            else str(req.trust_classification)
        ),
        fingerprint=fp,
        extracted_text=text_content[:2000],
        findings_json=json.dumps([f.model_dump() for f in finding_objs]),
    )
    db.add(record)
    db.commit()

    return IngestContentResponse(
        content_id=content_id,
        source_name=req.source_name,
        fingerprint=fp,
        trust_classification=req.trust_classification,
        findings_count=len(findings),
        findings=finding_objs,
        extracted_text_preview=text_content[:300],
    )


@router.get("/content/findings")
def list_content_findings(db: DbSession) -> list[dict[str, Any]]:
    records = (
        db.query(ContentFindingModel)
        .order_by(ContentFindingModel.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "content_id": r.content_id,
            "source_name": r.source_name,
            "source_type": r.source_type,
            "trust_classification": r.trust_classification,
            "fingerprint": r.fingerprint,
            "findings": safe_json_loads(r.findings_json, list),
            "created_at": r.created_at.isoformat(),
        }
        for r in records
    ]


@router.get("/approvals")
def list_approvals(db: DbSession) -> list[dict[str, Any]]:
    records = db.query(HumanApprovalModel).order_by(HumanApprovalModel.created_at.desc()).all()
    return [
        {
            "approval_id": r.approval_id,
            "task_id": r.task_id,
            "action_id": r.action_id,
            "action_fingerprint": r.action_fingerprint,
            "parameters": safe_json_loads(r.parameters_json, dict),
            "target_resource": r.target_resource,
            "destination": r.destination,
            "status": r.status,
            "risk_summary": r.risk_summary,
            "justification": r.justification,
            "signature": r.signature,
            "created_at": r.created_at.isoformat(),
            "expires_at": r.expires_at.isoformat(),
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "consumed_at": r.consumed_at.isoformat() if r.consumed_at else None,
        }
        for r in records
    ]


@router.post(
    "/approvals/{approval_id}/resolve",
    dependencies=[Depends(require_control_plane_caller)],
)
@router.post(
    "/approvals/{approval_id}/decision",
    dependencies=[Depends(require_control_plane_caller)],
)
def resolve_approval(
    approval_id: str, decision: HumanApprovalDecision, db: DbSession
) -> dict[str, Any]:
    ok, record, msg = ApprovalManager.resolve_approval(
        db=db,
        approval_id=approval_id,
        approved=decision.approved,
        justification=decision.justification,
    )
    if not ok or record is None:
        raise HTTPException(status_code=400, detail=msg)
    return {
        "approval_id": record.approval_id,
        "status": record.status,
        "signature": record.signature,
        "resolved_at": record.resolved_at.isoformat() if record.resolved_at else None,
    }
