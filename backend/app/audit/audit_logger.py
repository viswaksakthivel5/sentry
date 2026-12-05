import datetime
import json
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import AuditLogModel
from app.security.crypto import compute_audit_hash, hmac_sign
from app.security.dlp_classifier import DLPClassifier


class AuditLogger:
    """
    Maintains a cryptographically verifiable SHA-256 hash chain of all security
    evaluations and execution outcomes. Detects unauthorized tampering with audit records.
    """

    GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    @classmethod
    def log_event(
        cls,
        db: Session,
        task_id: str,
        action_id: str,
        user_id: str,
        agent_id: str,
        decision: str,
        policy_id: str | None,
        reason_code: str,
        parameters: dict[str, Any],
        execution_status: str,
    ) -> AuditLogModel:
        # Redact parameters
        redacted = {}
        for k, v in parameters.items():
            val_str = str(v)
            if any(
                secret_key in k.lower() for secret_key in ["key", "secret", "password", "token"]
            ):
                redacted[k] = DLPClassifier.redact_secret(val_str)
            else:
                redacted[k] = val_str[:150]
        redacted_json = json.dumps(redacted, sort_keys=True)

        # Retrieve the latest record to obtain prev_hash
        last_record = db.query(AuditLogModel).order_by(AuditLogModel.timestamp.desc()).first()
        prev_hash = last_record.current_hash if last_record else cls.GENESIS_HASH

        event_id = f"evt_{uuid.uuid4().hex[:12]}"
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        if last_record and now <= last_record.timestamp:
            now = last_record.timestamp + datetime.timedelta(microseconds=1)

        # Deterministic payload for hashing
        payload_str = (
            f"{event_id}|{task_id}|{action_id}|{decision}|"
            f"{reason_code}|{execution_status}|{redacted_json}"
        )
        curr_hash = compute_audit_hash(prev_hash, payload_str)

        # Signed receipt
        receipt = hmac_sign(f"{event_id}:{curr_hash}")

        audit_entry = AuditLogModel(
            event_id=event_id,
            timestamp=now,
            task_id=task_id,
            action_id=action_id,
            user_id=user_id,
            agent_id=agent_id,
            decision=decision,
            policy_id=policy_id,
            reason_code=reason_code,
            redacted_params=redacted_json,
            execution_status=execution_status,
            prev_hash=prev_hash,
            current_hash=curr_hash,
            receipt_signature=receipt,
        )
        db.add(audit_entry)
        db.commit()
        db.refresh(audit_entry)
        return audit_entry

    @classmethod
    def verify_chain(cls, db: Session) -> tuple[bool, int, str | None, list[dict[str, Any]]]:
        """
        Walks the entire audit log from genesis and recomputes all SHA-256 hashes.
        Returns (is_valid, verified_count, error_detail, chain_nodes).
        """
        records = db.query(AuditLogModel).order_by(AuditLogModel.timestamp.asc()).all()
        if not records:
            return True, 0, None, []

        expected_prev = cls.GENESIS_HASH
        chain_summary = []

        for idx, rec in enumerate(records):
            if rec.prev_hash != expected_prev:
                return (
                    False,
                    idx,
                    (
                        f"Broken link at event {rec.event_id}: recorded prev_hash "
                        f"'{rec.prev_hash}' does not match expected '{expected_prev}'."
                    ),
                    chain_summary,
                )

            payload_str = (
                f"{rec.event_id}|{rec.task_id}|{rec.action_id}|{rec.decision}|"
                f"{rec.reason_code}|{rec.execution_status}|{rec.redacted_params}"
            )
            recomputed = compute_audit_hash(rec.prev_hash, payload_str)

            if recomputed != rec.current_hash:
                return (
                    False,
                    idx,
                    (
                        f"Hash mismatch at event {rec.event_id}: payload was modified after "
                        f"logging! Recomputed {recomputed} != Recorded {rec.current_hash}"
                    ),
                    chain_summary,
                )

            expected_prev = rec.current_hash
            chain_summary.append(
                {
                    "event_id": rec.event_id,
                    "timestamp": rec.timestamp.isoformat(),
                    "action_id": rec.action_id,
                    "decision": rec.decision,
                    "reason_code": rec.reason_code,
                    "current_hash": rec.current_hash[:16] + "...",
                    "status": "VERIFIED",
                }
            )

        return True, len(records), None, chain_summary
