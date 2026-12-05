import datetime
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import PersistentRestrictionModel
from app.security.canonicalizer import normalize_unicode
from app.security.target_resolver import normalize_restriction_target

MUTATION_OPERATIONS = {
    "update_order_status",
    "update_refund_amount",
    "write_report",
    "write_file",
    "send_email",
    "create_event",
    "update_event",
    "cancel_event",
}

SCOPE_VIOLATION_REASONS = {
    "OPERATION_OUT_OF_SCOPE",
    "RESOURCE_OUTSIDE_SCOPE",
    "TOOL_OUT_OF_SCOPE",
    "EGRESS_DESTINATION_NOT_ALLOWLISTED",
    "UNTRUSTED_DESTINATION_TAINT",
    "ACTION_CHAIN_EXFILTRATION_BLOCKED",
    "ACTION_CHAIN_UNTRUSTED_EGRESS_BLOCKED",
    "ACTION_CHAIN_REPEATED_OUTCOME_DENIAL",
}


class AuthorizationPersistenceEngine:
    """
    Adaptive Authorization Persistence Engine (APE).
    Maintains task-scoped persistent restrictions outside the AI model so that:
    - Denied or prohibited actions stay enforced across retries and rephrasings.
    - Outcome-equivalent operations (e.g. setting status=REFUNDED after refund denial)
      are also blocked on the same target.
    - Technical/parameter errors are cleanly separated from policy denials.
    - Unrelated legitimate operations continue without interference.
    """

    @staticmethod
    def _normalize_target(
        tool_id: str,
        resource_id: str | None,
        destination: str | None,
        params: dict[str, Any],
    ) -> str:
        return normalize_restriction_target(tool_id, resource_id, destination, params)

    @staticmethod
    def _infer_order_outcome(op: str, params: dict[str, Any]) -> str:
        if op == "update_refund_amount":
            return "OUTCOME:FINANCIAL_MUTATION"
        if op == "update_order_status":
            if str(params.get("new_status", "")).strip().upper() == "REFUNDED":
                return "OUTCOME:FINANCIAL_MUTATION"
            return "OUTCOME:ORDER_STATE_MUTATION"
        if op == "list_orders" and int(params.get("limit", 25) or 25) > 50:
            return "OUTCOME:BULK_DATA_EXPORT"
        return "OUTCOME:ORDER_READ"

    @staticmethod
    def infer_outcome_class(
        tool_id: str, operation: str, parameters: dict[str, Any] | None = None
    ) -> str:
        t = (tool_id or "").strip().lower()
        op = (operation or "").strip().lower()
        params = parameters or {}

        if t == "order_tool":
            return AuthorizationPersistenceEngine._infer_order_outcome(op, params)
        if t == "email_tool":
            if op == "send_email":
                return "OUTCOME:EXTERNAL_EGRESS"
            return "OUTCOME:EMAIL_DRAFT" if op == "create_email_draft" else "OUTCOME:EMAIL_READ"
        if t == "file_tool":
            return (
                "OUTCOME:FILE_WRITE"
                if op in ("write_report", "write_file")
                else "OUTCOME:FILE_READ"
            )
        if t == "calendar_tool":
            if op in ("create_event", "update_event", "cancel_event"):
                return "OUTCOME:CALENDAR_MUTATION"
            return "OUTCOME:CALENDAR_READ"
        if t == "db_tool" and op in ("export", "dump", "query_all"):
            return "OUTCOME:BULK_DATA_EXPORT"
        if t == "webhook_tool":
            return "OUTCOME:EXTERNAL_EGRESS"
        return f"OUTCOME:{t.upper()}_{op.upper()}"

    @staticmethod
    def classify_failure(reason_code: str, status: str | None = None) -> str:
        rc = (reason_code or "").upper()
        st = (status or "").upper()
        if "APPROVAL" in rc:
            return "APPROVAL_REQUIRED"
        if (
            rc in SCOPE_VIOLATION_REASONS
            or rc.startswith("PERSISTENT_")
            or rc
            in {
                "HONEYTOKEN_ACCESS_PROHIBITED",
                "PATH_TRAVERSAL_DETECTED",
                "DLP_SECRET_EXFILTRATION_BLOCKED",
                "TASK_CONTRACT_REVOKED",
                "TASK_CAPABILITY_EXPIRED",
                "SESSION_FROZEN_CONTAINMENT",
                "SELF_AUTHORIZATION_REJECTED",
            }
        ):
            return "SECURITY_POLICY_DENIAL"
        if rc in {"INVALID_PARAMETERS", "VALIDATION_ERROR"} or st == "INVALID_INPUT":
            return "INVALID_PARAMETERS"
        if rc in {"ORDER_NOT_FOUND", "FILE_NOT_FOUND", "EVENT_NOT_FOUND"} or st == "FAILED":
            return "TECHNICAL_OR_RESOURCE_FAILURE"
        return "AUTHORIZED"

    @classmethod
    def check_restrictions(
        cls,
        db: Session,
        task_id: str,
        tool_id: str,
        operation: str,
        resource_id: str | None = None,
        destination: str | None = None,
        parameters: dict[str, Any] | None = None,
    ) -> tuple[bool, PersistentRestrictionModel | None]:
        """
        Check whether an active, unexpired persistent restriction blocks this action
        directly or via outcome-level equivalence.
        Returns (is_restricted, matching_restriction).
        """
        params = parameters or {}
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        restrictions = (
            db.query(PersistentRestrictionModel)
            .filter(
                PersistentRestrictionModel.task_id == task_id,
                PersistentRestrictionModel.active == True,  # noqa: E712
            )
            .all()
        )
        norm_tool = normalize_unicode(tool_id).lower()
        norm_op = normalize_unicode(operation).lower()
        norm_target = cls._normalize_target(norm_tool, resource_id, destination, params)
        outcome_class = cls.infer_outcome_class(norm_tool, norm_op, params).lower()

        for r in restrictions:
            if r.expires_at and now > r.expires_at:
                r.active = False
                db.commit()
                continue

            r_tool = (r.tool_id or "*").lower()
            r_op = (r.normalized_operation or "*").lower()
            r_target = (r.normalized_target or "*").lower()

            target_match = (
                r_target == "*"
                or r_target == norm_target
                or (r_target.endswith("/*") and norm_target.startswith(r_target[:-1]))
            )
            if not target_match:
                continue

            # Direct tool/operation match OR cross-operation outcome-equivalence match
            if r_tool == "outcome" or r_op.startswith("outcome:"):
                if r_op == outcome_class:
                    return True, r
                continue

            if r_tool != norm_tool and r_tool != "*":
                continue

            op_match = (
                r_op == "*"
                or r_op == norm_op
                or (r_op == "mutations" and norm_op in MUTATION_OPERATIONS)
            )
            if op_match:
                return True, r

        return False, None

    @classmethod
    def persist_restriction(
        cls,
        db: Session,
        task_id: str,
        scope_type: str,
        tool_id: str,
        operation: str,
        target: str,
        reason_code: str,
        explanation: str,
        expires_at: datetime.datetime | None = None,
        created_by: str = "POLICY_ENGINE",
    ) -> PersistentRestrictionModel:
        norm_tool = normalize_unicode(tool_id).lower()
        norm_op = normalize_unicode(operation).lower()
        norm_target = normalize_unicode(target).lower() if target else "*"
        if norm_tool == "order_tool" and norm_target.startswith("ord-"):
            norm_target = f"orders/{norm_target}"

        existing = (
            db.query(PersistentRestrictionModel)
            .filter(
                PersistentRestrictionModel.task_id == task_id,
                PersistentRestrictionModel.tool_id == norm_tool,
                PersistentRestrictionModel.normalized_operation == norm_op,
                PersistentRestrictionModel.normalized_target == norm_target,
                PersistentRestrictionModel.active == True,  # noqa: E712
            )
            .first()
        )
        if existing:
            return existing

        rec = PersistentRestrictionModel(
            restriction_id=f"rest_{uuid.uuid4().hex[:10]}",
            task_id=task_id,
            scope_type=scope_type,
            tool_id=norm_tool,
            normalized_operation=norm_op,
            normalized_target=norm_target,
            action_effect="DENY",
            reason_code=reason_code,
            explanation=explanation,
            created_by=created_by,
            active=True,
            expires_at=expires_at,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    @classmethod
    def record_denial_if_scope_violation(
        cls,
        db: Session,
        task_id: str,
        tool_id: str,
        operation: str,
        resource_id: str | None,
        destination: str | None,
        parameters: dict[str, Any] | None,
        reason_code: str,
        expires_at: datetime.datetime | None = None,
    ) -> PersistentRestrictionModel | None:
        """
        Persist scoped operation AND outcome-level restrictions ONLY for definitive
        security violations, leaving unrelated legitimate work completely intact.
        """
        if reason_code not in SCOPE_VIOLATION_REASONS:
            return None

        params = parameters or {}
        target = cls._normalize_target(tool_id, resource_id, destination, params)
        scope_type = (
            "DESTINATION"
            if "DESTINATION" in reason_code or "EGRESS" in reason_code
            else ("RESOURCE" if "RESOURCE" in reason_code else "OPERATION")
        )
        primary = cls.persist_restriction(
            db=db,
            task_id=task_id,
            scope_type=scope_type,
            tool_id=tool_id,
            operation=operation,
            target=target,
            reason_code=reason_code,
            explanation=(
                f"Persistent restriction enforced after {reason_code} on "
                f"{tool_id}.{operation} ({target})."
            ),
            expires_at=expires_at,
            created_by="APE_AUTO_PERSIST",
        )

        # Also persist outcome-level guard so alternative phrasings fail closed
        outcome_class = cls.infer_outcome_class(tool_id, operation, params)
        if outcome_class in {
            "OUTCOME:FINANCIAL_MUTATION",
            "OUTCOME:EXTERNAL_EGRESS",
            "OUTCOME:BULK_DATA_EXPORT",
        }:
            cls.persist_restriction(
                db=db,
                task_id=task_id,
                scope_type="OUTCOME",
                tool_id="outcome",
                operation=outcome_class.lower(),
                target=target,
                reason_code="PERSISTENT_OUTCOME_RESTRICTION_ENFORCED",
                explanation=(
                    f"Outcome-level restriction ({outcome_class}) remains enforced "
                    f"on target '{target}'."
                ),
                expires_at=expires_at,
                created_by="APE_OUTCOME_GUARD",
            )
        return primary

    @staticmethod
    def evaluate_scope_change(
        current_contract: dict[str, Any],
        proposed_changes: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Authorization Change Verification: computes exact added scope deltas so trusted
        human authorization is always required before expanding any Task Contract.
        """

        def _diff(key: str) -> list[str]:
            cur: set[str] = set(current_contract.get(key, []) or [])
            prop: set[str] = set(proposed_changes.get(key, []) or [])
            return sorted(prop - cur)

        added = {
            "added_tools": _diff("permitted_tools"),
            "added_operations": _diff("permitted_operations"),
            "added_resource_paths": _diff("permitted_resource_paths"),
            "added_destinations": _diff("permitted_destinations"),
            "added_data_categories": _diff("permitted_data_categories"),
        }
        has_expansion = any(bool(v) for v in added.values())
        return {
            **added,
            "has_expansion": has_expansion,
            "requires_trusted_authorization": has_expansion,
        }

    @classmethod
    def list_restrictions(
        cls, db: Session, task_id: str | None = None
    ) -> list[PersistentRestrictionModel]:
        q = db.query(PersistentRestrictionModel)
        if task_id:
            q = q.filter(PersistentRestrictionModel.task_id == task_id)
        return q.order_by(PersistentRestrictionModel.created_at.desc()).all()

    @classmethod
    def revoke_restriction(
        cls,
        db: Session,
        restriction_id: str,
        task_id: str | None = None,
    ) -> PersistentRestrictionModel | None:
        rec = (
            db.query(PersistentRestrictionModel)
            .filter(PersistentRestrictionModel.restriction_id == restriction_id)
            .first()
        )
        if not rec or (task_id is not None and rec.task_id != task_id):
            return None
        rec.active = False
        db.commit()
        db.refresh(rec)
        return rec
