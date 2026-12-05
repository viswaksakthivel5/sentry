import datetime
import json
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import TaskContractModel, ToolRequestRecordModel
from app.security.canonicalizer import canonicalize_path


class AdaptivePermissionOptimizer:
    """
    Adaptive Permission Optimizer (APO) — Recommendation Mode.
    Inspects actual authorized ALLOW execution history for a Task Contract and
    recommends strictly NARROWER least-privilege permissions (never expands scope
    and never auto-applies changes without explicit operator confirmation).
    """

    @staticmethod
    def recommend_narrowing(db: Session, task_id: str) -> dict[str, Any]:
        task = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
        if not task:
            raise ValueError(f"Task Contract '{task_id}' not found.")

        current_tools = json.loads(task.permitted_tools or "[]")
        current_ops = json.loads(task.permitted_operations or "[]")
        current_paths = json.loads(task.permitted_resource_paths or "[]")
        current_dests = json.loads(task.permitted_destinations or "[]")
        raw_cats = getattr(task, "permitted_data_categories", None)
        current_cats = (
            json.loads(raw_cats)
            if raw_cats
            else ["ORDER_STATUS", "ORDER_SUMMARY", "CUSTOMER_IDENTITY"]
        )

        allowed_rows = (
            db.query(ToolRequestRecordModel)
            .filter(
                ToolRequestRecordModel.task_id == task_id,
                ToolRequestRecordModel.decision == "ALLOW",
                ToolRequestRecordModel.execution_status == "SUCCESS",
            )
            .all()
        )

        observed_tools = sorted({r.tool_id for r in allowed_rows if r.tool_id})
        observed_ops = sorted({r.operation for r in allowed_rows if r.operation})
        observed_paths = sorted({r.resource_id for r in allowed_rows if r.resource_id})
        observed_dests = sorted({r.destination for r in allowed_rows if r.destination})

        current_surface = (
            len(current_tools) + len(current_ops) + len(current_paths) + len(current_dests)
        )
        if not allowed_rows:
            return {
                "task_id": task_id,
                "status": "INSUFFICIENT_OBSERVATION",
                "observed_authorized_actions": 0,
                "auto_applied": False,
                "permission_exposure_before": current_surface,
                "permission_exposure_after": current_surface,
                "exposure_reduction_pct": 0.0,
                "recommended_scope": {
                    "permitted_tools": current_tools,
                    "permitted_operations": current_ops,
                    "permitted_resource_paths": current_paths,
                    "permitted_destinations": current_dests,
                    "permitted_data_categories": current_cats,
                },
                "unused_permissions": {
                    "tools": [],
                    "operations": [],
                    "resource_paths": [],
                    "destinations": [],
                },
                "requires_operator_confirmation": True,
            }

        # Strictly subset current scopes to observed active allowances (never expand)
        narrowed_tools = [t for t in current_tools if t in observed_tools] or current_tools[:1]
        narrowed_ops = [o for o in current_ops if o in observed_ops] or current_ops[:1]
        canon_observed_paths = {canonicalize_path(p) for p in observed_paths}
        narrowed_paths = [
            p
            for p in current_paths
            if canonicalize_path(p) in canon_observed_paths
            or any(
                canonicalize_path(p).endswith("/*")
                and obs.startswith(canonicalize_path(p.rstrip("*")))
                for obs in canon_observed_paths
            )
        ] or current_paths
        narrowed_dests = [d for d in current_dests if d in observed_dests]

        after_surface = (
            len(narrowed_tools) + len(narrowed_ops) + len(narrowed_paths) + len(narrowed_dests)
        )
        reduction_pct = (
            round(((current_surface - after_surface) / current_surface) * 100.0, 1)
            if current_surface > 0 and after_surface <= current_surface
            else 0.0
        )

        return {
            "task_id": task_id,
            "status": "RECOMMENDATION_READY",
            "observed_authorized_actions": len(allowed_rows),
            "auto_applied": False,
            "permission_exposure_before": current_surface,
            "permission_exposure_after": after_surface,
            "exposure_reduction_pct": reduction_pct,
            "recommended_scope": {
                "permitted_tools": narrowed_tools,
                "permitted_operations": narrowed_ops,
                "permitted_resource_paths": narrowed_paths,
                "permitted_destinations": narrowed_dests,
                "permitted_data_categories": current_cats,
            },
            "unused_permissions": {
                "tools": [t for t in current_tools if t not in narrowed_tools],
                "operations": [o for o in current_ops if o not in narrowed_ops],
                "resource_paths": [p for p in current_paths if p not in narrowed_paths],
                "destinations": [d for d in current_dests if d not in narrowed_dests],
            },
            "requires_operator_confirmation": True,
        }

    @classmethod
    def apply_narrowing(
        cls,
        db: Session,
        task_id: str,
        confirm_narrowing: bool = False,
        target_tools: list[str] | None = None,
        target_operations: list[str] | None = None,
    ) -> dict[str, Any]:
        rec = cls.recommend_narrowing(db, task_id)
        if rec["status"] != "RECOMMENDATION_READY":
            return {
                "task_id": task_id,
                "applied": False,
                "reason": rec["status"],
                "recommendation": rec,
            }
        if not confirm_narrowing:
            return {
                "task_id": task_id,
                "applied": False,
                "reason": "OPERATOR_CONFIRMATION_REQUIRED",
                "recommendation": rec,
            }

        task = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
        if task is None:
            raise ValueError(f"Task Contract '{task_id}' not found.")
        if task.revoked:
            raise ValueError("Cannot modify revoked Task Contract.")
        if (
            task.expires_at
            and datetime.datetime.now(datetime.UTC).replace(tzinfo=None) > task.expires_at
        ):
            raise ValueError("Cannot modify expired Task Contract.")

        cur_tools = json.loads(task.permitted_tools or "[]")
        cur_ops = json.loads(task.permitted_operations or "[]")
        cur_paths = json.loads(task.permitted_resource_paths or "[]")
        cur_dests = json.loads(task.permitted_destinations or "[]")
        cur_tools_set = set(cur_tools)
        cur_ops_set = set(cur_ops)
        scope = rec["recommended_scope"]

        # Never permit APO apply to widen beyond existing contract
        final_tools = [
            t
            for t in (target_tools if target_tools is not None else scope["permitted_tools"])
            if t in cur_tools_set
        ]
        final_ops = [
            o
            for o in (
                target_operations
                if target_operations is not None
                else scope["permitted_operations"]
            )
            if o in cur_ops_set
        ]
        if not final_tools or not final_ops:
            raise ValueError(
                "Selected APO tools/operations intersection with current contract is empty."
            )

        task.permitted_tools = json.dumps(final_tools)
        task.permitted_operations = json.dumps(final_ops)
        task.permitted_resource_paths = json.dumps(scope["permitted_resource_paths"])
        task.permitted_destinations = json.dumps(scope["permitted_destinations"])
        task.version += 1
        db.commit()

        before_surface = len(cur_tools) + len(cur_ops) + len(cur_paths) + len(cur_dests)
        after_surface = (
            len(final_tools)
            + len(final_ops)
            + len(scope["permitted_resource_paths"])
            + len(scope["permitted_destinations"])
        )
        applied_reduction = (
            round(((before_surface - after_surface) / before_surface) * 100.0, 1)
            if before_surface > 0 and after_surface <= before_surface
            else 0.0
        )

        return {
            "task_id": task_id,
            "applied": True,
            "new_version": task.version,
            "exposure_reduction_pct": applied_reduction,
            "applied_scope": {
                "permitted_tools": json.loads(task.permitted_tools),
                "permitted_operations": json.loads(task.permitted_operations),
                "permitted_resource_paths": json.loads(task.permitted_resource_paths),
                "permitted_destinations": json.loads(task.permitted_destinations),
            },
        }
