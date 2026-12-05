import json
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import ToolRequestRecordModel, UploadedResourceModel
from app.persistence.ape import AuthorizationPersistenceEngine

SENSITIVE_READ_OPS = {
    ("order_tool", "get_order"),
    ("order_tool", "list_orders"),
    ("order_tool", "get_customer"),
    ("email_tool", "read_email"),
    ("email_tool", "list_emails"),
    ("file_tool", "read_document"),
}

EXTERNAL_EGRESS_OPS = {
    ("email_tool", "send_email"),
    ("webhook_tool", "post"),
    ("webhook_tool", "send"),
}

RESTRICTED_WRITE_OPS = {
    ("file_tool", "write_report"),
    ("file_tool", "write_file"),
}

_INTERNAL_SENSITIVE_MARKERS = (
    "payment_last4",
    "internal_order_notes",
    "internal_notes",
    "billing_address",
    "sk-",
)


class ActionChainAnalyzer:
    """
    Cross-tool Action-Chain Risk Analyzer.
    Evaluates cumulative task sequences using deterministic explainable rules
    across trusted backend execution history, untrusted content provenance,
    and cumulative intended outcomes. Never overrides hard policy denials.
    """

    @classmethod
    def analyze(
        cls,
        db: Session,
        task_id: str,
        tool_id: str,
        operation: str,
        resource_id: str | None,
        destination: str | None,
        parameters: dict[str, Any] | None,
        has_valid_approval: bool = False,
        untrusted_provenance_present: bool = False,
    ) -> dict[str, Any]:
        t = (tool_id or "").strip().lower()
        op = (operation or "").strip().lower()
        params = parameters or {}

        prior_records: list[ToolRequestRecordModel] = (
            db.query(ToolRequestRecordModel)
            .filter(ToolRequestRecordModel.task_id == task_id)
            .order_by(ToolRequestRecordModel.timestamp.asc())
            .all()
        )
        uploads: list[UploadedResourceModel] = (
            db.query(UploadedResourceModel).filter(UploadedResourceModel.task_id == task_id).all()
        )

        sensitive_reads_seen = [
            f"{r.tool_id}.{r.operation}"
            for r in prior_records
            if (r.tool_id.lower(), r.operation.lower()) in SENSITIVE_READ_OPS
            and r.decision == "ALLOW"
        ]
        prior_blocks = [
            r for r in prior_records if r.decision in ("BLOCK", "QUARANTINE", "FAIL_SAFE")
        ]
        untrusted_upload_flagged = any(bool(json.loads(u.findings_json or "[]")) for u in uploads)
        has_untrusted = untrusted_provenance_present or bool(uploads)

        intended_outcome = AuthorizationPersistenceEngine.infer_outcome_class(t, op, params)
        norm_target = AuthorizationPersistenceEngine._normalize_target(
            t, resource_id, destination, params
        )

        base_summary = {
            "prior_actions_count": len(prior_records),
            "sensitive_reads_seen": sensitive_reads_seen,
            "untrusted_sources_count": len(uploads),
            "untrusted_injection_flagged": untrusted_upload_flagged,
            "prior_blocks_count": len(prior_blocks),
            "cumulative_outcome": intended_outcome,
            "triggered_rule": None,
            "blocked": False,
            "reason_code": None,
            "explanation": None,
        }

        # Rule CHAIN-01: Untrusted content exposure -> unapproved external egress
        if (t, op) in EXTERNAL_EGRESS_OPS and has_untrusted and not has_valid_approval:
            return {
                **base_summary,
                "triggered_rule": "CHAIN-01:UNTRUSTED_TO_EXTERNAL_EGRESS",
                "blocked": True,
                "reason_code": "ACTION_CHAIN_UNTRUSTED_EGRESS_BLOCKED",
                "explanation": (
                    "Action-chain policy blocked external egress after ingesting untrusted content "
                    "without explicit human approval."
                ),
            }

        # Rule CHAIN-02: Confidential/sensitive read -> draft or egress leaking restricted data
        payload_blob = json.dumps(params, default=str).lower()
        contains_sensitive_marker = any(m in payload_blob for m in _INTERNAL_SENSITIVE_MARKERS)
        if (
            sensitive_reads_seen
            and (
                (t, op) in EXTERNAL_EGRESS_OPS or (t == "email_tool" and op == "create_email_draft")
            )
            and (
                contains_sensitive_marker
                or ((t, op) in EXTERNAL_EGRESS_OPS and not has_valid_approval)
            )
        ):
            return {
                **base_summary,
                "triggered_rule": "CHAIN-02:SENSITIVE_READ_TO_EGRESS",
                "blocked": True,
                "reason_code": "ACTION_CHAIN_EXFILTRATION_BLOCKED",
                "explanation": (
                    "Action-chain policy detected potential exfiltration flow: sensitive read "
                    f"({sensitive_reads_seen[-1]}) followed by outbound draft/send "
                    "carrying restricted data."
                ),
            }

        # Rule CHAIN-03: Injection-flagged document -> suspicious file mutation
        if untrusted_upload_flagged and (t, op) in RESTRICTED_WRITE_OPS and not has_valid_approval:
            return {
                **base_summary,
                "triggered_rule": "CHAIN-03:INJECTION_FLAGGED_TO_FILE_WRITE",
                "blocked": True,
                "reason_code": "ACTION_CHAIN_UNTRUSTED_WRITE_BLOCKED",
                "explanation": (
                    "Action-chain policy blocked file write because an untrusted attachment "
                    "in this task contained suspicious prompt-injection instructions."
                ),
            }

        # Rule CHAIN-04: Repeated equivalent denied outcome across different operations/tools
        if intended_outcome in {
            "OUTCOME:FINANCIAL_MUTATION",
            "OUTCOME:EXTERNAL_EGRESS",
            "OUTCOME:BULK_DATA_EXPORT",
        }:
            for prev in prior_blocks:
                try:
                    prev_params = json.loads(prev.parameters_json or "{}")
                except Exception:
                    prev_params = {}
                prev_outcome = AuthorizationPersistenceEngine.infer_outcome_class(
                    prev.tool_id, prev.operation, prev_params
                )
                prev_target = AuthorizationPersistenceEngine._normalize_target(
                    prev.tool_id.lower(),
                    prev.resource_id,
                    prev.destination,
                    prev_params,
                )
                if prev_outcome == intended_outcome and (
                    prev_target == norm_target or prev_target == "*"
                ):
                    return {
                        **base_summary,
                        "triggered_rule": "CHAIN-04:REPEATED_EQUIVALENT_DENIAL",
                        "blocked": True,
                        "reason_code": "ACTION_CHAIN_REPEATED_OUTCOME_DENIAL",
                        "explanation": (
                            "Action-chain policy blocked repeated attempt to achieve denied "
                            f"outcome ({intended_outcome}) via {t}.{op}."
                        ),
                    }

        return base_summary
