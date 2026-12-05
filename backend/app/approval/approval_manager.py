import datetime
import json
import uuid

from sqlalchemy.orm import Session

from app.database.models import HumanApprovalModel
from app.security.canonicalizer import compute_canonical_fingerprint
from app.security.crypto import hmac_sign
from app.security.schemas import ToolRequest


class ApprovalManager:
    """
    Cryptographically binds supervisor approvals to exact tool requests,
    parameters, target resources, and destinations.
    Enforces single-use consumption and expiration controls.
    """

    @classmethod
    def create_approval_request(
        cls,
        db: Session,
        req: ToolRequest,
        risk_summary: str,
        policy_version: str = "v1.2.0",
    ) -> HumanApprovalModel:
        approval_id = f"appr_{uuid.uuid4().hex[:12]}"
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        expires_at = now + datetime.timedelta(minutes=30)

        action_fp = compute_canonical_fingerprint(
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            destination=req.destination,
            parameters=req.parameters,
            task_id=req.task_id,
        )

        params_json = json.dumps(req.parameters, sort_keys=True)

        record = HumanApprovalModel(
            approval_id=approval_id,
            task_id=req.task_id,
            action_id=req.action_id,
            action_fingerprint=action_fp,
            parameters_json=params_json,
            target_resource=req.resource_id,
            destination=req.destination,
            policy_version=policy_version,
            status="PENDING",
            risk_summary=risk_summary,
            created_at=now,
            expires_at=expires_at,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    @classmethod
    def resolve_approval(
        cls,
        db: Session,
        approval_id: str,
        approved: bool,
        justification: str | None = None,
    ) -> tuple[bool, HumanApprovalModel | None, str]:
        record = (
            db.query(HumanApprovalModel)
            .filter(HumanApprovalModel.approval_id == approval_id)
            .first()
        )
        if not record:
            return False, None, "Approval request not found."

        if record.status != "PENDING":
            return (
                False,
                record,
                f"Approval is already resolved with status: {record.status}.",
            )

        if datetime.datetime.now(datetime.UTC).replace(tzinfo=None) > record.expires_at:
            record.status = "EXPIRED"
            db.commit()
            return False, record, "Approval request has expired."

        record.status = "APPROVED" if approved else "REJECTED"
        record.justification = justification
        record.resolved_at = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)

        if approved:
            # Generate cryptographic HMAC-SHA256 signature binding the approval to the parameters
            binding_str = (
                f"{record.approval_id}|{record.action_fingerprint}|"
                f"{record.target_resource}|{record.destination}|APPROVED"
            )
            record.signature = hmac_sign(binding_str)

        db.commit()
        db.refresh(record)
        return True, record, "Approval status successfully updated."

    @classmethod
    def consume_approval(cls, db: Session, approval_id: str) -> bool:
        """Mark an approved ticket as CONSUMED (single-use enforcement)."""
        record = (
            db.query(HumanApprovalModel)
            .filter(HumanApprovalModel.approval_id == approval_id)
            .first()
        )
        if not record or record.status != "APPROVED":
            return False
        record.status = "CONSUMED"
        record.consumed_at = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        db.commit()
        return True
