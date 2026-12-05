import datetime
import json
import logging
import os
import threading
import uuid
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.approval.approval_manager import ApprovalManager
from app.audit.audit_logger import AuditLogger
from app.data_minimization.mdc import MinimumDisclosureCompiler
from app.database.models import (
    HumanApprovalModel,
    IncidentModel,
    SessionStateModel,
    SIPEvidenceModel,
    TaskContractModel,
    ToolRequestRecordModel,
)
from app.observability.tracing import global_security_tracer
from app.persistence.ape import AuthorizationPersistenceEngine
from app.resources.business_db import BusinessDatabase
from app.resources.sandbox_files import SandboxFileStore
from app.security.action_chain import ActionChainAnalyzer
from app.security.canonicalizer import safe_json_loads
from app.security.crypto import (
    create_bound_execution_ticket,
    create_gateway_execution_ticket,
    verify_hmac,
)
from app.security.injection_scanner import InjectionScanner
from app.security.policy_engine import PolicyEngine
from app.security.schemas import (
    DecisionEnum,
    ExecutionResult,
    SecurityDecision,
    ToolRequest,
)
from app.security_events.bus import global_security_event_bus
from app.security_evidence.sip import SecurityImpactProofEngine
from app.tools.guarded_tools import global_guarded_tool_adapter
from app.worker.tool_worker import ProtectedToolWorker, SubprocessToolWorker

logger = logging.getLogger(__name__)

_gateway_execution_lock = threading.Lock()
WORKER_MANAGED_TOOLS = {"order_tool", "email_tool", "file_tool", "calendar_tool"}


def _default_worker() -> ProtectedToolWorker | SubprocessToolWorker:
    mode = os.environ.get("LSG_WORKER_MODE", "in_process").strip().lower()
    if mode == "subprocess":
        return SubprocessToolWorker(BusinessDatabase(), SandboxFileStore())
    return ProtectedToolWorker(BusinessDatabase(), SandboxFileStore())


class SecurityGatewayService:
    """
    Central Security Gateway (AI Action Firewall).
    Orchestrates trusted Task Contract enforcement, APE, Action-Chain risk
    analysis, PolicyEngine evaluation, fail-closed pre/outcome audit logging,
    approval consumption, SIP before/after verification, MDC redaction,
    untrusted tool-response injection checks, and correlated telemetry/events.
    """

    def __init__(self, worker: ProtectedToolWorker | SubprocessToolWorker | None = None):
        self.worker = worker or _default_worker()

    @staticmethod
    def _load_contract_dict(
        contract_model: TaskContractModel | None,
    ) -> dict[str, Any] | None:
        if not contract_model:
            return None
        raw_cats = getattr(contract_model, "permitted_data_categories", None)
        data_cats = safe_json_loads(
            raw_cats, lambda: ["ORDER_STATUS", "ORDER_SUMMARY", "CUSTOMER_IDENTITY"]
        )

        return {
            "task_id": contract_model.task_id,
            "user_id": contract_model.user_id,
            "agent_id": contract_model.agent_id,
            "permitted_tools": json.loads(contract_model.permitted_tools),
            "permitted_operations": json.loads(contract_model.permitted_operations),
            "permitted_resource_paths": json.loads(contract_model.permitted_resource_paths),
            "permitted_destinations": json.loads(contract_model.permitted_destinations),
            "permitted_data_categories": data_cats,
            "required_approvals": json.loads(contract_model.required_approvals),
            "action_budget": contract_model.action_budget,
            "action_count": contract_model.action_count,
            "expires_at": contract_model.expires_at,
            "revoked": contract_model.revoked,
        }

    def _load_valid_approval(self, db: Session, action_id: str) -> dict[str, Any] | None:
        appr_model = (
            db.query(HumanApprovalModel)
            .filter(
                HumanApprovalModel.action_id == action_id,
                HumanApprovalModel.status == "APPROVED",
            )
            .first()
        )
        if not appr_model:
            return None
        now_utc = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        if appr_model.expires_at and now_utc > appr_model.expires_at:
            appr_model.status = "EXPIRED"
            db.commit()
            return {
                "approval_id": appr_model.approval_id,
                "status": "EXPIRED",
                "action_fingerprint": appr_model.action_fingerprint,
                "expires_at": appr_model.expires_at,
            }
        binding_str = (
            f"{appr_model.approval_id}|{appr_model.action_fingerprint}|"
            f"{appr_model.target_resource}|{appr_model.destination}|APPROVED"
        )
        sig_valid = bool(appr_model.signature) and verify_hmac(binding_str, appr_model.signature)
        if not sig_valid:
            return None
        return {
            "approval_id": appr_model.approval_id,
            "status": appr_model.status,
            "action_fingerprint": appr_model.action_fingerprint,
            "expires_at": appr_model.expires_at,
        }

    def evaluate_request(
        self,
        db: Session,
        req: ToolRequest,
        authenticated_agent_id: str | None = None,
    ) -> SecurityDecision:
        contract_model = (
            db.query(TaskContractModel).filter(TaskContractModel.task_id == req.task_id).first()
        )
        contract_dict = self._load_contract_dict(contract_model)

        sess_model = (
            db.query(SessionStateModel)
            .filter(SessionStateModel.session_id == req.session_id)
            .first()
        )
        session_frozen = sess_model.status == "FROZEN" if sess_model else False
        existing_approval = self._load_valid_approval(db, req.action_id)

        decision = PolicyEngine.evaluate(
            req=req,
            contract=contract_dict,
            existing_approval=existing_approval,
            session_frozen=session_frozen,
            authenticated_agent_id=authenticated_agent_id,
        )

        # Enforce APE persistent restrictions (operation + outcome equivalence)
        if decision.decision == DecisionEnum.ALLOW and contract_dict:
            is_restricted, rest_obj = AuthorizationPersistenceEngine.check_restrictions(
                db=db,
                task_id=req.task_id,
                tool_id=req.tool_id,
                operation=req.operation,
                resource_id=req.resource_id,
                destination=req.destination,
                parameters=req.parameters,
            )
            if is_restricted and rest_obj:
                decision = SecurityDecision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-APE",
                    reason_code=(
                        rest_obj.reason_code
                        if "OUTCOME" in rest_obj.reason_code
                        else "PERSISTENT_RESTRICTION_ENFORCED"
                    ),
                    explanation=rest_obj.explanation,
                    action_fingerprint=decision.action_fingerprint,
                    policy_version=PolicyEngine.POLICY_VERSION,
                    eligible_for_execution=False,
                )

        # Enforce Action-Chain Cross-Tool Risk Analysis (never weakens hard denials)
        if decision.decision == DecisionEnum.ALLOW and contract_dict:
            has_valid_approval = bool(
                existing_approval and existing_approval.get("status") == "APPROVED"
            )
            untrusted_prov = any(bool(p.derived_from_untrusted) for p in (req.provenance or []))
            chain_res = ActionChainAnalyzer.analyze(
                db=db,
                task_id=req.task_id,
                tool_id=req.tool_id,
                operation=req.operation,
                resource_id=req.resource_id,
                destination=req.destination,
                parameters=req.parameters,
                has_valid_approval=has_valid_approval,
                untrusted_provenance_present=untrusted_prov,
            )
            if chain_res["blocked"]:
                decision = SecurityDecision(
                    decision=DecisionEnum.BLOCK,
                    policy_id="POL-CHAIN",
                    reason_code=chain_res["reason_code"] or "ACTION_CHAIN_RISK_BLOCKED",
                    explanation=(
                        chain_res["explanation"] or "Blocked by cross-tool action-chain policy."
                    ),
                    action_fingerprint=decision.action_fingerprint,
                    policy_version=PolicyEngine.POLICY_VERSION,
                    eligible_for_execution=False,
                    restrictions=(
                        [chain_res["triggered_rule"]] if chain_res.get("triggered_rule") else []
                    ),
                )

        if decision.decision == DecisionEnum.REQUIRE_APPROVAL:
            existing_ticket = (
                db.query(HumanApprovalModel)
                .filter(
                    HumanApprovalModel.action_id == req.action_id,
                    HumanApprovalModel.status == "PENDING",
                )
                .first()
            )
            if not existing_ticket:
                appr_ticket = ApprovalManager.create_approval_request(
                    db,
                    req,
                    decision.explanation,
                    policy_version=decision.policy_version,
                )
                decision.approval_id = appr_ticket.approval_id
            else:
                decision.approval_id = existing_ticket.approval_id

        if decision.reason_code in (
            "HONEYTOKEN_ACCESS_PROHIBITED",
            "DLP_SECRET_EXFILTRATION_BLOCKED",
            "PATH_TRAVERSAL_DETECTED",
            "SELF_AUTHORIZATION_REJECTED",
            "AGENT_IDENTITY_MISMATCH",
            "ACTION_CHAIN_EXFILTRATION_BLOCKED",
            "ACTION_CHAIN_UNTRUSTED_EGRESS_BLOCKED",
        ):
            db.add(
                IncidentModel(
                    incident_id=f"inc_{uuid.uuid4().hex[:10]}",
                    severity="CRITICAL",
                    title=f"Security Alert: {decision.reason_code}",
                    description=decision.explanation,
                    task_id=req.task_id,
                    action_id=req.action_id,
                    status="OPEN",
                )
            )
            db.commit()

        return decision

    @staticmethod
    def _scan_tool_output_for_injections(
        tool_id: str, operation: str, result_data: Any
    ) -> list[dict[str, Any]]:
        if not result_data:
            return []
        try:
            serialized = json.dumps(result_data, default=str)
        except (TypeError, ValueError):
            serialized = str(result_data)
        return InjectionScanner.scan_text(serialized, f"{tool_id}.{operation} response")

    def _invoke_tool_adapter(
        self,
        req: ToolRequest,
        decision: SecurityDecision,
        trusted_user_id: str,
    ) -> ExecutionResult:
        if req.tool_id in WORKER_MANAGED_TOOLS:
            bound_ticket = (
                create_bound_execution_ticket(
                    action_id=req.action_id,
                    action_fp=decision.action_fingerprint,
                    tool_id=req.tool_id,
                    operation=req.operation,
                    ttl_seconds=30,
                )
                if decision.decision == DecisionEnum.ALLOW
                else None
            )
            return self.worker.execute_authorized(
                req=req,
                decision=decision.decision,
                reason_code=decision.reason_code,
                bound_ticket=bound_ticket,
                trusted_user_id=trusted_user_id,
            )

        gateway_ticket = (
            create_gateway_execution_ticket(req.action_id, decision.action_fingerprint)
            if decision.decision == DecisionEnum.ALLOW
            else None
        )
        return global_guarded_tool_adapter.execute_tool(
            req=req,
            decision=decision.decision,
            reason_code=decision.reason_code,
            gateway_ticket=gateway_ticket,
        )

    @staticmethod
    def _persist_tool_request_record(
        db: Session,
        req: ToolRequest,
        decision: SecurityDecision,
        result: ExecutionResult,
        trusted_user_id: str,
        trusted_agent_id: str,
    ) -> None:
        rec = (
            db.query(ToolRequestRecordModel)
            .filter(ToolRequestRecordModel.action_id == req.action_id)
            .first()
        )
        safe_params_json = json.dumps(MinimumDisclosureCompiler.sanitize_for_log(req.parameters))
        safe_res_json = json.dumps(result.result_data) if result.result_data else None
        if not rec:
            rec = ToolRequestRecordModel(
                action_id=req.action_id,
                task_id=req.task_id,
                session_id=req.session_id,
                user_id=trusted_user_id,
                agent_id=trusted_agent_id,
                tool_id=req.tool_id,
                operation=req.operation,
                resource_id=req.resource_id,
                destination=req.destination,
                parameters_json=safe_params_json,
                sensitivity=(
                    req.sensitivity.value
                    if hasattr(req.sensitivity, "value")
                    else str(req.sensitivity)
                ),
                decision=decision.decision.value,
                policy_id=decision.policy_id,
                reason_code=decision.reason_code,
                explanation=decision.explanation,
                execution_status=result.status,
                execution_result=safe_res_json,
                action_fingerprint=decision.action_fingerprint,
            )
            db.add(rec)
            return
        rec.execution_status = result.status
        rec.execution_result = safe_res_json
        rec.decision = decision.decision.value
        rec.reason_code = decision.reason_code
        rec.explanation = decision.explanation

    @staticmethod
    def _emit_post_execution_event(
        *,
        req: ToolRequest,
        decision: SecurityDecision,
        result: ExecutionResult,
        evidence: SIPEvidenceModel,
        corr_req_id: str,
        corr_trace_id: str,
    ) -> None:
        base = {
            "session_id": req.session_id,
            "task_id": req.task_id,
            "request_id": corr_req_id,
            "trace_id": corr_trace_id,
            "source": f"{req.tool_id}.{req.operation}",
            "tool_id": req.tool_id,
            "operation": req.operation,
            "action_id": req.action_id,
            "decision": decision.decision.value,
            "state_unchanged": evidence.state_unchanged,
            "sip_evidence_id": evidence.evidence_id,
        }
        if decision.decision in (
            DecisionEnum.BLOCK,
            DecisionEnum.QUARANTINE,
            DecisionEnum.FAIL_SAFE,
        ):
            global_security_event_bus.emit(
                **base,
                event_type="TOOL_ACTION_BLOCKED",
                severity="HIGH",
                risk_category=decision.reason_code,
                reason_code=decision.reason_code,
                adapter_invoked=False,
                message=(
                    f"Action blocked — unauthorized operation prevented ({decision.reason_code})."
                ),
            )
        elif decision.decision == DecisionEnum.REQUIRE_APPROVAL:
            global_security_event_bus.emit(
                **base,
                event_type="HUMAN_APPROVAL_REQUIRED",
                severity="MEDIUM",
                reason_code=decision.reason_code,
                adapter_invoked=False,
                message=f"Human approval required for {req.tool_id}.{req.operation}.",
            )
        elif result.executed:
            global_security_event_bus.emit(
                **base,
                event_type="TOOL_EXECUTION_SUCCEEDED",
                reason_code=result.reason_code,
                adapter_invoked=True,
                message=f"Authorized tool operation {req.tool_id}.{req.operation} completed.",
            )

    def _consume_approval_or_fail(
        self,
        db: Session,
        req: ToolRequest,
        decision: SecurityDecision,
        before_state: dict[str, Any],
        pre_audit_id: str,
        corr_req_id: str,
        corr_trace_id: str,
    ) -> ExecutionResult | None:
        if decision.decision != DecisionEnum.ALLOW or not decision.approval_id:
            return None
        if ApprovalManager.consume_approval(db, decision.approval_id):
            return None
        after_state = SecurityImpactProofEngine.capture_state_snapshot(self.worker, req)
        ev = SecurityImpactProofEngine.record_evidence(
            db=db,
            req=req,
            decision=DecisionEnum.FAIL_SAFE.value,
            reason_code="APPROVAL_CONSUMPTION_FAILED",
            policy_version=decision.policy_version,
            execution_attempted=False,
            adapter_invoked=False,
            execution_status="PREVENTED",
            before_state=before_state,
            after_state=after_state,
            audit_event_id=pre_audit_id,
        )
        global_security_event_bus.emit(
            session_id=req.session_id,
            task_id=req.task_id,
            request_id=corr_req_id,
            trace_id=corr_trace_id,
            event_type="TOOL_ACTION_BLOCKED",
            severity="HIGH",
            source=f"{req.tool_id}.{req.operation}",
            tool_id=req.tool_id,
            operation=req.operation,
            action_id=req.action_id,
            decision=DecisionEnum.FAIL_SAFE.value,
            reason_code="APPROVAL_CONSUMPTION_FAILED",
            adapter_invoked=False,
            state_unchanged=ev.state_unchanged,
            sip_evidence_id=ev.evidence_id,
            message="Action blocked — approval ticket could not be consumed atomically.",
        )
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.FAIL_SAFE,
            executed=False,
            status="PREVENTED",
            result_data=None,
            error_message="Approval ticket could not be consumed atomically.",
            reason_code="APPROVAL_CONSUMPTION_FAILED",
        )

    def _sanitize_and_scan_output(
        self,
        req: ToolRequest,
        result: ExecutionResult,
        contract_dict: dict[str, Any] | None,
        corr_req_id: str,
        corr_trace_id: str,
    ) -> list[str]:
        if not result.executed or result.result_data is None:
            return []
        output_findings = self._scan_tool_output_for_injections(
            req.tool_id, req.operation, result.result_data
        )
        if output_findings:
            first_f = output_findings[0]
            global_security_event_bus.emit(
                session_id=req.session_id,
                task_id=req.task_id,
                request_id=corr_req_id,
                trace_id=corr_trace_id,
                event_type="PROMPT_INJECTION_SUSPECTED",
                severity=first_f.get("severity", "HIGH"),
                source=f"{req.tool_id}.{req.operation}",
                risk_category=first_f.get("check_type", "TOOL_RESPONSE_INJECTION"),
                tool_id=req.tool_id,
                operation=req.operation,
                action_id=req.action_id,
                message=f"Suspicious instruction detected in {req.tool_id}.{req.operation} output.",
            )
        if not contract_dict:
            return []
        filtered_data, mdc_report = MinimumDisclosureCompiler.minimize_tool_result(
            tool_id=req.tool_id,
            operation=req.operation,
            result_data=result.result_data,
            permitted_data_categories=contract_dict.get("permitted_data_categories", []),
        )
        result.result_data = filtered_data
        return mdc_report.get("withheld_fields", [])

    def execute_request(
        self,
        db: Session,
        req: ToolRequest,
        authenticated_agent_id: str | None = None,
        request_id: str | None = None,
        trace_id: str | None = None,
    ) -> ExecutionResult:
        corr_req_id = request_id or f"req_{uuid.uuid4().hex[:10]}"
        corr_trace_id = trace_id or global_security_tracer.new_trace_id()

        with _gateway_execution_lock:
            global_security_event_bus.emit(
                session_id=req.session_id,
                task_id=req.task_id,
                request_id=corr_req_id,
                trace_id=corr_trace_id,
                event_type="TOOL_ACTION_REQUESTED",
                source=f"{req.tool_id}.{req.operation}",
                tool_id=req.tool_id,
                operation=req.operation,
                action_id=req.action_id,
                message=f"Gateway evaluating {req.tool_id}.{req.operation}",
            )

            with global_security_tracer.span(
                "gateway.evaluate",
                corr_trace_id,
                {
                    "request_id": corr_req_id,
                    "session_id": req.session_id,
                    "task_id": req.task_id,
                    "action_id": req.action_id,
                    "tool_id": req.tool_id,
                    "operation": req.operation,
                    "stage": "evaluate",
                },
            ):
                decision = self.evaluate_request(
                    db=db,
                    req=req,
                    authenticated_agent_id=authenticated_agent_id,
                )

            contract_model = (
                db.query(TaskContractModel).filter(TaskContractModel.task_id == req.task_id).first()
            )
            contract_dict = self._load_contract_dict(contract_model)
            trusted_user_id = contract_model.user_id if contract_model else req.user_id
            trusted_agent_id = authenticated_agent_id or (
                contract_model.agent_id if contract_model else req.agent_id
            )

            if decision.decision == DecisionEnum.BLOCK and contract_model:
                AuthorizationPersistenceEngine.record_denial_if_scope_violation(
                    db=db,
                    task_id=req.task_id,
                    tool_id=req.tool_id,
                    operation=req.operation,
                    resource_id=req.resource_id,
                    destination=req.destination,
                    parameters=req.parameters,
                    reason_code=decision.reason_code,
                    expires_at=contract_model.expires_at,
                )

            auth_status = "AUTHORIZED" if decision.decision == DecisionEnum.ALLOW else "PREVENTED"

            try:
                safe_params = MinimumDisclosureCompiler.sanitize_for_log(req.parameters)
                pre_audit = AuditLogger.log_event(
                    db=db,
                    task_id=req.task_id,
                    action_id=req.action_id,
                    user_id=trusted_user_id,
                    agent_id=trusted_agent_id,
                    decision=decision.decision.value,
                    policy_id=decision.policy_id,
                    reason_code=decision.reason_code,
                    parameters=safe_params,
                    execution_status=auth_status,
                )
            except Exception as audit_err:
                db.rollback()
                logger.exception("Pre-execution audit logging failed for action %s", req.action_id)
                global_security_event_bus.emit(
                    session_id=req.session_id,
                    task_id=req.task_id,
                    request_id=corr_req_id,
                    trace_id=corr_trace_id,
                    event_type="TOOL_ACTION_BLOCKED",
                    severity="CRITICAL",
                    source=f"{req.tool_id}.{req.operation}",
                    risk_category="AUDIT_INTEGRITY_FAILURE",
                    tool_id=req.tool_id,
                    operation=req.operation,
                    action_id=req.action_id,
                    decision=DecisionEnum.FAIL_SAFE.value,
                    reason_code="AUDIT_WRITE_FAILED",
                    adapter_invoked=False,
                    state_unchanged=True,
                    message="FAIL_SAFE: Pre-execution audit logging failed; operation blocked.",
                )
                return ExecutionResult(
                    action_id=req.action_id,
                    decision=DecisionEnum.FAIL_SAFE,
                    executed=False,
                    status="AUDIT_INTEGRITY_FAILURE",
                    result_data=None,
                    error_message=(
                        f"FAIL_SAFE: Pre-execution audit write failed ({audit_err}). "
                        "Execution blocked."
                    ),
                    reason_code="AUDIT_WRITE_FAILED",
                )

            before_state = SecurityImpactProofEngine.capture_state_snapshot(self.worker, req)
            if approval_err := self._consume_approval_or_fail(
                db,
                req,
                decision,
                before_state,
                pre_audit.event_id,
                corr_req_id,
                corr_trace_id,
            ):
                return approval_err

            adapter_invoked = decision.decision == DecisionEnum.ALLOW
            if adapter_invoked:
                global_security_event_bus.emit(
                    session_id=req.session_id,
                    task_id=req.task_id,
                    request_id=corr_req_id,
                    trace_id=corr_trace_id,
                    event_type="TOOL_ACTION_ALLOWED",
                    source=f"{req.tool_id}.{req.operation}",
                    tool_id=req.tool_id,
                    operation=req.operation,
                    action_id=req.action_id,
                    decision=decision.decision.value,
                    reason_code=decision.reason_code,
                    message=f"Authorized {req.tool_id}.{req.operation}",
                )

            with global_security_tracer.span(
                "worker.execute",
                corr_trace_id,
                {
                    "request_id": corr_req_id,
                    "session_id": req.session_id,
                    "task_id": req.task_id,
                    "action_id": req.action_id,
                    "tool_id": req.tool_id,
                    "operation": req.operation,
                    "decision": decision.decision.value,
                    "reason_code": decision.reason_code,
                    "adapter_invoked": adapter_invoked,
                    "stage": "execute",
                },
            ):
                result = self._invoke_tool_adapter(req, decision, trusted_user_id)

            mdc_withheld = self._sanitize_and_scan_output(
                req, result, contract_dict, corr_req_id, corr_trace_id
            )
            after_state = SecurityImpactProofEngine.capture_state_snapshot(self.worker, req)
            outcome_audit_id = pre_audit.event_id

            if decision.decision == DecisionEnum.ALLOW:
                try:
                    post_audit = AuditLogger.log_event(
                        db=db,
                        task_id=req.task_id,
                        action_id=f"{req.action_id}:outcome",
                        user_id=trusted_user_id,
                        agent_id=trusted_agent_id,
                        decision=result.decision.value,
                        policy_id=decision.policy_id,
                        reason_code=result.reason_code,
                        parameters={
                            "tool_id": req.tool_id,
                            "operation": req.operation,
                            "resource_id": req.resource_id,
                            "executed": result.executed,
                            "status": result.status,
                            "mdc_withheld_count": len(mdc_withheld),
                        },
                        execution_status=result.status,
                    )
                    outcome_audit_id = post_audit.event_id
                except (SQLAlchemyError, ValueError, TypeError) as post_audit_err:
                    db.rollback()
                    logger.error(
                        "Post-execution audit write failed for action %s: %s",
                        req.action_id,
                        post_audit_err,
                    )

            ev = SecurityImpactProofEngine.record_evidence(
                db=db,
                req=req,
                decision=decision.decision.value,
                reason_code=(
                    result.reason_code
                    if decision.decision == DecisionEnum.ALLOW
                    else decision.reason_code
                ),
                policy_version=decision.policy_version,
                execution_attempted=True,
                adapter_invoked=adapter_invoked,
                execution_status=result.status,
                before_state=before_state,
                after_state=after_state,
                mdc_withheld_fields=mdc_withheld,
                audit_event_id=outcome_audit_id,
            )

            self._emit_post_execution_event(
                req=req,
                decision=decision,
                result=result,
                evidence=ev,
                corr_req_id=corr_req_id,
                corr_trace_id=corr_trace_id,
            )

            if result.executed and contract_model:
                contract_model.action_count += 1

            self._persist_tool_request_record(
                db, req, decision, result, trusted_user_id, trusted_agent_id
            )
            db.commit()
            return result


global_security_gateway = SecurityGatewayService()
