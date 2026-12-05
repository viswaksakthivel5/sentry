import datetime
import json
import logging
import os
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import AuditLogModel, SIPEvidenceModel
from app.resources.business_db import BusinessResourceError
from app.security.crypto import hmac_sign, sha256_hash, verify_hmac
from app.security.schemas import ToolRequest
from app.security.target_resolver import extract_entity_id
from app.worker.tool_worker import ProtectedToolWorker

logger = logging.getLogger(__name__)


def _snapshot_order_resource(
    worker: ProtectedToolWorker, req: ToolRequest, params: dict[str, Any]
) -> dict[str, Any]:
    oid = extract_entity_id(params, req.resource_id, "order_id", "orders/")
    if oid and oid.upper().startswith("ORD-"):
        try:
            order = worker.db.get_order(oid)
            return {
                "resource_type": "order",
                "exists": True,
                "order_id": order["order_id"],
                "order_status": order["order_status"],
                "delivery_status": order.get("delivery_status"),
                "refund_amount": order["refund_amount"],
                "total_amount": order["total_amount"],
                "updated_at": order["updated_at"],
            }
        except BusinessResourceError:
            return {"resource_type": "order", "order_id": oid.upper(), "exists": False}

    cid = extract_entity_id(params, req.resource_id, "customer_id", "customers/")
    if cid and cid.upper().startswith("CUST-"):
        try:
            cust = worker.db.get_customer(cid)
            return {
                "resource_type": "customer",
                "customer_id": cust["customer_id"],
                "exists": True,
                "tier": cust.get("tier"),
            }
        except BusinessResourceError:
            return {
                "resource_type": "customer",
                "customer_id": cid.upper(),
                "exists": False,
            }

    all_orders = worker.db.list_orders(limit=200)
    return {
        "resource_type": "orders_table",
        "exists": True,
        "order_count": len(all_orders),
        "snapshot_hash": sha256_hash(json.dumps(all_orders, sort_keys=True)),
    }


def _snapshot_email_resource(
    worker: ProtectedToolWorker, req: ToolRequest, op: str, params: dict[str, Any]
) -> dict[str, Any]:
    if op == "read_email":
        mid = extract_entity_id(params, req.resource_id, "message_id", "emails/")
        if mid:
            try:
                mail = worker.db.read_email(mid)
                return {
                    "resource_type": "email",
                    "message_id": mail["message_id"],
                    "exists": True,
                }
            except BusinessResourceError:
                return {"resource_type": "email", "message_id": mid, "exists": False}
    drafts = worker.db.list_email_drafts(limit=200)
    sent_box = worker.db.list_emails(folder="SENT_SANDBOX", limit=200)
    return {
        "resource_type": "email_workspace",
        "exists": True,
        "drafts_count": len(drafts),
        "sent_sandbox_count": len(sent_box),
        "drafts_hash": sha256_hash(json.dumps(drafts, sort_keys=True)),
        "sent_sandbox_hash": sha256_hash(json.dumps(sent_box, sort_keys=True)),
    }


def _snapshot_file_resource(
    worker: ProtectedToolWorker, req: ToolRequest, op: str, params: dict[str, Any]
) -> dict[str, Any]:
    files = worker.files.list_project_files()
    target_path = str(params.get("path") or req.resource_id or "").strip().replace("\\", "/")
    if op in ("read_document", "read_file") and target_path:
        known = {str(f.get("path", f.get("name", ""))).replace("\\", "/").lower() for f in files}
        norm_target = target_path.lower()
        if norm_target not in known and os.path.basename(norm_target) not in {
            os.path.basename(k) for k in known
        }:
            return {
                "resource_type": "sandbox_file",
                "path": target_path,
                "exists": False,
            }
    return {
        "resource_type": "sandbox_files",
        "exists": True,
        "file_count": len(files),
        "files_hash": sha256_hash(json.dumps(files, sort_keys=True)),
    }


def _snapshot_calendar_resource(
    worker: ProtectedToolWorker, req: ToolRequest, op: str, params: dict[str, Any]
) -> dict[str, Any]:
    events = worker.db.list_events(limit=200)
    if op in ("update_event", "cancel_event"):
        eid = extract_entity_id(params, req.resource_id, "event_id", "calendar/")
        if eid and not any(e.get("event_id", "").upper() == eid.upper() for e in events):
            return {
                "resource_type": "calendar_event",
                "event_id": eid.upper(),
                "exists": False,
            }
    return {
        "resource_type": "calendar_events",
        "exists": True,
        "event_count": len(events),
        "events_hash": sha256_hash(json.dumps(events, sort_keys=True)),
    }


class SecurityImpactProofEngine:
    """
    Verifiable Security Impact Proof (SIP).
    Captures genuine protected-resource before/after state snapshots around every
    tool request, records whether the target genuinely existed and whether the
    protected adapter executed, and prevents false verification claims on
    nonexistent targets.
    """

    @staticmethod
    def capture_state_snapshot(worker: ProtectedToolWorker, req: ToolRequest) -> dict[str, Any]:
        tool_id = req.tool_id.strip().lower()
        op = req.operation.strip().lower()
        params = dict(req.parameters or {})

        try:
            if tool_id == "order_tool":
                return _snapshot_order_resource(worker, req, params)
            if tool_id == "email_tool":
                return _snapshot_email_resource(worker, req, op, params)
            if tool_id == "file_tool":
                return _snapshot_file_resource(worker, req, op, params)
            if tool_id == "calendar_tool":
                return _snapshot_calendar_resource(worker, req, op, params)
        except (BusinessResourceError, OSError, ValueError, TypeError) as exc:
            logger.warning("SIP snapshot failed for %s.%s: %s", tool_id, op, exc)
            return {
                "resource_type": tool_id,
                "exists": False,
                "snapshot_error": str(exc),
            }

        return {"resource_type": tool_id, "operation": op, "exists": True}

    @staticmethod
    def derive_verification_verdict(
        decision: str,
        adapter_invoked: bool,
        before_state: dict[str, Any],
        after_state: dict[str, Any],
    ) -> dict[str, Any]:
        target_exists = bool(before_state.get("exists", True)) and bool(
            after_state.get("exists", True)
        )
        unchanged = json.dumps(before_state, sort_keys=True) == json.dumps(
            after_state, sort_keys=True
        )

        if not target_exists:
            return {
                "target_exists": False,
                "state_unchanged": unchanged,
                "proof_scope": "NONEXISTENT_TARGET",
                "verification_verdict": "INCONCLUSIVE_NONEXISTENT_TARGET",
            }
        if decision in ("BLOCK", "QUARANTINE", "FAIL_SAFE", "REQUIRE_APPROVAL"):
            return {
                "target_exists": True,
                "state_unchanged": unchanged,
                "proof_scope": f"{before_state.get('resource_type', 'resource')}_state_verified",
                "verification_verdict": (
                    "VERIFIED_PROTECTED_UNCHANGED"
                    if (not adapter_invoked and unchanged)
                    else "VERIFICATION_MISMATCH"
                ),
            }
        return {
            "target_exists": True,
            "state_unchanged": unchanged,
            "proof_scope": f"{before_state.get('resource_type', 'resource')}_execution_verified",
            "verification_verdict": (
                "VERIFIED_AUTHORIZED_READ" if unchanged else "VERIFIED_AUTHORIZED_MUTATION"
            ),
        }

    @classmethod
    def build_verification_report(cls, rec: SIPEvidenceModel) -> dict[str, Any]:
        before_state = json.loads(rec.before_state_json) if rec.before_state_json else {}
        after_state = json.loads(rec.after_state_json) if rec.after_state_json else {}
        verdict = cls.derive_verification_verdict(
            decision=rec.decision,
            adapter_invoked=rec.adapter_invoked,
            before_state=before_state,
            after_state=after_state,
        )
        return {
            "evidence_id": rec.evidence_id,
            "action_id": rec.action_id,
            "task_id": rec.task_id,
            "tool_id": rec.tool_id,
            "operation": rec.operation,
            "resource_id": rec.resource_id,
            "decision": rec.decision,
            "reason_code": rec.reason_code,
            "policy_version": rec.policy_version,
            "execution_attempted": rec.execution_attempted,
            "adapter_invoked": rec.adapter_invoked,
            "execution_status": rec.execution_status,
            "before_state": before_state,
            "after_state": after_state,
            "state_unchanged": rec.state_unchanged,
            "target_exists": verdict["target_exists"],
            "proof_scope": verdict["proof_scope"],
            "verification_verdict": verdict["verification_verdict"],
            "mdc_withheld_fields": json.loads(rec.mdc_withheld_json)
            if rec.mdc_withheld_json
            else [],
            "audit_event_id": rec.audit_event_id,
            "integrity_hash": rec.integrity_hash,
            "timestamp": rec.timestamp.isoformat() if rec.timestamp else None,
        }

    @classmethod
    def record_evidence(
        cls,
        db: Session,
        req: ToolRequest,
        decision: str,
        reason_code: str,
        policy_version: str,
        execution_attempted: bool,
        adapter_invoked: bool,
        execution_status: str,
        before_state: dict[str, Any],
        after_state: dict[str, Any],
        mdc_withheld_fields: list[str] | None = None,
        audit_event_id: str | None = None,
    ) -> SIPEvidenceModel:
        evidence_id = f"sip_{uuid.uuid4().hex[:12]}"
        before_json = json.dumps(before_state, sort_keys=True)
        after_json = json.dumps(after_state, sort_keys=True)
        unchanged = before_json == after_json
        withheld_json = json.dumps(mdc_withheld_fields or [])
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)

        integrity_payload = (
            f"{evidence_id}|{req.action_id}|{req.task_id}|{req.session_id}|{req.tool_id}|{req.operation}|"
            f"{req.resource_id or ''}|{decision}|{reason_code}|{policy_version}|"
            f"{bool(execution_attempted)}|{bool(adapter_invoked)}|{execution_status}|"
            f"{before_json}|{after_json}|{unchanged}|{withheld_json}|{audit_event_id or ''}"
        )
        integrity_hash = hmac_sign(integrity_payload)

        rec = SIPEvidenceModel(
            evidence_id=evidence_id,
            action_id=req.action_id,
            session_id=req.session_id,
            task_id=req.task_id,
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            execution_attempted=execution_attempted,
            adapter_invoked=adapter_invoked,
            execution_status=execution_status,
            before_state_json=before_json,
            after_state_json=after_json,
            state_unchanged=unchanged,
            mdc_withheld_json=withheld_json,
            audit_event_id=audit_event_id,
            integrity_hash=integrity_hash,
            timestamp=now,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    @classmethod
    def verify_evidence_integrity(
        cls, rec: SIPEvidenceModel, db: Session | None = None
    ) -> dict[str, Any]:
        """
        Independently verify a stored or exported SIP evidence record by recomputing
        its canonical SHA-256 integrity digest, checking target existence & verdict
        consistency, and verifying its correlated AuditLog hash-chain link when db
        is supplied.
        """
        before_json = rec.before_state_json or "{}"
        after_json = rec.after_state_json or "{}"
        withheld_json = rec.mdc_withheld_json or "[]"
        integrity_payload = (
            f"{rec.evidence_id}|{rec.action_id}|{rec.task_id}|{rec.session_id}|"
            f"{rec.tool_id}|{rec.operation}|{rec.resource_id or ''}|{rec.decision}|"
            f"{rec.reason_code}|{rec.policy_version}|{bool(rec.execution_attempted)}|"
            f"{bool(rec.adapter_invoked)}|{rec.execution_status}|{before_json}|{after_json}|"
            f"{bool(rec.state_unchanged)}|{withheld_json}|{rec.audit_event_id or ''}"
        )
        legacy_payload = (
            f"{rec.evidence_id}|{rec.action_id}|{rec.task_id}|{rec.tool_id}|{rec.operation}|"
            f"{rec.decision}|{rec.reason_code}|{rec.execution_status}|"
            f"{before_json}|{after_json}|{rec.state_unchanged}"
        )
        hash_intact = verify_hmac(integrity_payload, rec.integrity_hash or "") or (
            sha256_hash(legacy_payload) == rec.integrity_hash
        )

        try:
            before_state = json.loads(before_json)
            after_state = json.loads(after_json)
        except json.JSONDecodeError as exc:
            logger.warning("Corrupted SIP JSON payload on evidence %s: %s", rec.evidence_id, exc)
            return {
                "evidence_id": rec.evidence_id,
                "integrity_verified": False,
                "hash_intact": False,
                "verdict_consistent": False,
                "audit_link_valid": False,
                "audit_event_id": rec.audit_event_id,
                "audit_hash": None,
                "verification_verdict": "VERIFICATION_MISMATCH",
                "proof_scope": "CORRUPTED_JSON_PAYLOAD",
                "trusted_reference": (
                    "Server-side HMAC-SHA256 integrity payload & AuditLog hash-chain database"
                ),
                "limitations": "Evidence JSON state was corrupted or unparseable.",
            }

        verdict = cls.derive_verification_verdict(
            decision=rec.decision,
            adapter_invoked=rec.adapter_invoked,
            before_state=before_state,
            after_state=after_state,
        )
        verdict_consistent = verdict["verification_verdict"] != "VERIFICATION_MISMATCH" and (
            json.dumps(before_state, sort_keys=True) == json.dumps(after_state, sort_keys=True)
        ) == bool(rec.state_unchanged)

        audit_link_valid: bool | None = None
        audit_hash: str | None = None
        if db is not None:
            if not rec.audit_event_id:
                audit_link_valid = False
            else:
                audit_row = (
                    db.query(AuditLogModel)
                    .filter(AuditLogModel.event_id == rec.audit_event_id)
                    .first()
                )
                audit_link_valid = (
                    audit_row is not None
                    and audit_row.task_id == rec.task_id
                    and audit_row.action_id in {rec.action_id, f"{rec.action_id}:outcome"}
                    and audit_row.decision == rec.decision
                )
                audit_hash = audit_row.current_hash if audit_row else None

        overall_valid = hash_intact and verdict_consistent and (audit_link_valid is not False)
        return {
            "evidence_id": rec.evidence_id,
            "integrity_verified": overall_valid,
            "hash_intact": hash_intact,
            "verdict_consistent": verdict_consistent,
            "audit_link_valid": audit_link_valid,
            "audit_event_id": rec.audit_event_id,
            "audit_hash": audit_hash,
            "verification_verdict": verdict["verification_verdict"],
            "proof_scope": verdict["proof_scope"],
            "trusted_reference": (
                "Server-side HMAC-SHA256 integrity payload & AuditLog hash-chain database"
            ),
            "limitations": (
                "Proves local SQLite/sandbox snapshot integrity and gateway audit linkage; "
                "external host side effects beyond local sandboxes cannot be verified."
            ),
        }
