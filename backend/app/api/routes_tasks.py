"""Operator session, Task Contract lifecycle, APO, and APE restriction endpoints."""

from __future__ import annotations

import hmac
import json
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel

from app.api.deps import (
    DEFAULT_DATA_CATEGORIES,
    DbSession,
    OptionalHeader,
    enforce_rate_limit,
    require_control_plane_caller,
    safe_json_loads,
    utc_now,
)
from app.database.models import TaskContractModel
from app.persistence.ape import AuthorizationPersistenceEngine
from app.security.apo import AdaptivePermissionOptimizer
from app.security.crypto import create_operator_session_token
from app.security.schemas import TaskContractCreate, TaskContractResponse
from app.security.task_contract import TaskContractCompiler

router = APIRouter()


class ScopeChangeRequest(BaseModel):
    permitted_tools: list[str] | None = None
    permitted_operations: list[str] | None = None
    permitted_resource_paths: list[str] | None = None
    permitted_destinations: list[str] | None = None
    permitted_data_categories: list[str] | None = None
    confirm_authorization: bool = False


class APOApplyRequest(BaseModel):
    confirm_narrowing: bool = False
    target_tools: list[str] | None = None
    target_operations: list[str] | None = None


class RestrictionCreateRequest(BaseModel):
    scope_type: str = "OPERATION"
    tool_id: str
    operation: str
    target: str = "*"
    reason_code: str = "ADMIN_RESTRICTION"
    explanation: str = "Persistent restriction enforced by user policy."


def _serialize_contract(m: TaskContractModel) -> TaskContractResponse:
    raw_cats = getattr(m, "permitted_data_categories", None)
    cats = safe_json_loads(raw_cats, lambda: list(DEFAULT_DATA_CATEGORIES))
    return TaskContractResponse(
        task_id=m.task_id,
        original_request=m.original_request,
        user_id=m.user_id,
        agent_id=m.agent_id,
        permitted_tools=safe_json_loads(m.permitted_tools, list),
        permitted_operations=safe_json_loads(m.permitted_operations, list),
        permitted_resource_paths=safe_json_loads(m.permitted_resource_paths, list),
        permitted_destinations=safe_json_loads(m.permitted_destinations, list),
        sensitivity_limit=m.sensitivity_limit,
        permitted_data_categories=cats,
        required_approvals=safe_json_loads(m.required_approvals, list),
        action_budget=m.action_budget,
        action_count=m.action_count,
        created_at=m.created_at,
        expires_at=m.expires_at,
        revoked=m.revoked,
        version=m.version,
    )


@router.post("/auth/operator-session", dependencies=[Depends(enforce_rate_limit)])
def issue_operator_session(
    response: Response,
    x_principal_role: OptionalHeader = None,
    x_agent_token: OptionalHeader = None,
    x_bootstrap_secret: OptionalHeader = None,
) -> dict[str, Any]:
    """Issue a signed HttpOnly SameSite=Strict operator cookie for the local control-plane UI."""
    if x_agent_token or (x_principal_role and x_principal_role.strip().lower() == "agent"):
        raise HTTPException(
            status_code=403,
            detail={
                "reason_code": "AGENT_CONTROL_PLANE_FORBIDDEN",
                "message": "AI agents cannot obtain operator control-plane sessions.",
            },
        )
    env_mode = (
        (os.environ.get("LSG_ENV") or os.environ.get("ENVIRONMENT") or "development")
        .strip()
        .lower()
    )
    strict_auth = os.environ.get("LSG_REQUIRE_OPERATOR_AUTH", "0").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    bootstrap_req = os.environ.get("LSG_OPERATOR_BOOTSTRAP_SECRET", "").strip()
    if (env_mode == "production" or strict_auth or bootstrap_req) and (
        not bootstrap_req
        or not x_bootstrap_secret
        or not hmac.compare_digest(x_bootstrap_secret, bootstrap_req)
    ):
        raise HTTPException(
            status_code=401,
            detail={
                "reason_code": "OPERATOR_BOOTSTRAP_REQUIRED",
                "message": "Valid bootstrap secret required.",
            },
        )

    token = create_operator_session_token("human_operator")
    response.set_cookie(
        key="lsg_operator_session",
        value=token,
        httponly=True,
        samesite="strict",
        secure=(env_mode == "production"),
        max_age=43200,
    )
    return {
        "authenticated": True,
        "operator_id": "human_operator",
        "auth_scheme": "HMAC_SHA256_HTTPONLY",
    }


@router.post(
    "/tasks",
    response_model=TaskContractResponse,
    dependencies=[Depends(require_control_plane_caller)],
)
def create_task(req: TaskContractCreate, db: DbSession) -> TaskContractResponse:
    contract_dict = TaskContractCompiler.compile_from_request(req)
    model = TaskContractModel(
        task_id=contract_dict["task_id"],
        original_request=contract_dict["original_request"],
        user_id=contract_dict["user_id"],
        agent_id=contract_dict["agent_id"],
        permitted_tools=json.dumps(contract_dict["permitted_tools"]),
        permitted_operations=json.dumps(contract_dict["permitted_operations"]),
        permitted_resource_paths=json.dumps(contract_dict["permitted_resource_paths"]),
        permitted_destinations=json.dumps(contract_dict["permitted_destinations"]),
        sensitivity_limit=contract_dict["sensitivity_limit"],
        permitted_data_categories=json.dumps(
            contract_dict.get("permitted_data_categories", list(DEFAULT_DATA_CATEGORIES))
        ),
        required_approvals=json.dumps(contract_dict["required_approvals"]),
        action_budget=contract_dict["action_budget"],
        action_count=0,
        created_at=contract_dict["created_at"],
        expires_at=contract_dict["expires_at"],
        revoked=False,
        version=1,
        capabilities_json=contract_dict["capabilities_json"],
    )
    db.add(model)
    db.commit()
    db.refresh(model)
    return _serialize_contract(model)


@router.get("/tasks", response_model=list[TaskContractResponse])
def list_tasks(db: DbSession) -> list[TaskContractResponse]:
    models = db.query(TaskContractModel).order_by(TaskContractModel.created_at.desc()).all()
    return [_serialize_contract(m) for m in models]


@router.get("/tasks/{task_id}", response_model=TaskContractResponse)
def get_task(task_id: str, db: DbSession) -> TaskContractResponse:
    m = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
    if not m:
        raise HTTPException(status_code=404, detail="Task Contract not found")
    return _serialize_contract(m)


@router.post("/tasks/{task_id}/revoke", dependencies=[Depends(require_control_plane_caller)])
def revoke_task(task_id: str, db: DbSession) -> dict[str, Any]:
    m = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
    if not m:
        raise HTTPException(status_code=404, detail="Task Contract not found")
    m.revoked = True
    db.commit()
    return {
        "task_id": task_id,
        "status": "REVOKED",
        "revoked_at": utc_now().isoformat(),
    }


@router.post(
    "/tasks/{task_id}/scope-change",
    dependencies=[Depends(require_control_plane_caller)],
)
def verify_and_apply_scope_change(
    task_id: str,
    req: ScopeChangeRequest,
    db: DbSession,
) -> dict[str, Any]:
    task = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task Contract not found")
    if task.revoked:
        raise HTTPException(status_code=400, detail="Revoked Task Contract cannot be expanded.")

    current = {
        "permitted_tools": safe_json_loads(task.permitted_tools, list),
        "permitted_operations": safe_json_loads(task.permitted_operations, list),
        "permitted_resource_paths": safe_json_loads(task.permitted_resource_paths, list),
        "permitted_destinations": safe_json_loads(task.permitted_destinations, list),
        "permitted_data_categories": safe_json_loads(
            task.permitted_data_categories,
            lambda: list(DEFAULT_DATA_CATEGORIES),
        ),
    }
    proposed = {
        "permitted_tools": (
            req.permitted_tools if req.permitted_tools is not None else current["permitted_tools"]
        ),
        "permitted_operations": (
            req.permitted_operations
            if req.permitted_operations is not None
            else current["permitted_operations"]
        ),
        "permitted_resource_paths": (
            req.permitted_resource_paths
            if req.permitted_resource_paths is not None
            else current["permitted_resource_paths"]
        ),
        "permitted_destinations": (
            req.permitted_destinations
            if req.permitted_destinations is not None
            else current["permitted_destinations"]
        ),
        "permitted_data_categories": (
            req.permitted_data_categories
            if req.permitted_data_categories is not None
            else current["permitted_data_categories"]
        ),
    }
    delta = AuthorizationPersistenceEngine.evaluate_scope_change(current, proposed)
    if delta["requires_trusted_authorization"] and not req.confirm_authorization:
        return {
            "task_id": task_id,
            "applied": False,
            "authorization_required": True,
            "scope_delta": delta,
        }

    task.permitted_tools = json.dumps(proposed["permitted_tools"])
    task.permitted_operations = json.dumps(proposed["permitted_operations"])
    task.permitted_resource_paths = json.dumps(proposed["permitted_resource_paths"])
    task.permitted_destinations = json.dumps(proposed["permitted_destinations"])
    task.permitted_data_categories = json.dumps(proposed["permitted_data_categories"])
    task.version += 1
    db.commit()
    return {
        "task_id": task_id,
        "applied": True,
        "new_version": task.version,
        "scope_delta": delta,
    }


@router.get("/tasks/{task_id}/apo-recommendations")
def get_apo_recommendations(task_id: str, db: DbSession) -> dict[str, Any]:
    try:
        return AdaptivePermissionOptimizer.recommend_narrowing(db, task_id)
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve)) from ve


@router.post(
    "/tasks/{task_id}/apo-apply",
    dependencies=[Depends(require_control_plane_caller)],
)
def apply_apo_recommendations(
    task_id: str,
    req: APOApplyRequest,
    db: DbSession,
) -> dict[str, Any]:
    try:
        return AdaptivePermissionOptimizer.apply_narrowing(
            db=db,
            task_id=task_id,
            confirm_narrowing=req.confirm_narrowing,
            target_tools=req.target_tools,
            target_operations=req.target_operations,
        )
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve)) from ve


@router.get("/tasks/{task_id}/restrictions")
def list_task_restrictions(task_id: str, db: DbSession) -> list[dict[str, Any]]:
    rows = AuthorizationPersistenceEngine.list_restrictions(db, task_id=task_id)
    return [
        {
            "restriction_id": r.restriction_id,
            "task_id": r.task_id,
            "scope_type": r.scope_type,
            "tool_id": r.tool_id,
            "normalized_operation": r.normalized_operation,
            "normalized_target": r.normalized_target,
            "action_effect": r.action_effect,
            "reason_code": r.reason_code,
            "explanation": r.explanation,
            "created_by": r.created_by,
            "active": r.active,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post(
    "/tasks/{task_id}/restrictions",
    dependencies=[Depends(require_control_plane_caller)],
)
def create_task_restriction(
    task_id: str,
    req: RestrictionCreateRequest,
    db: DbSession,
) -> dict[str, Any]:
    task = db.query(TaskContractModel).filter(TaskContractModel.task_id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task Contract not found")
    r = AuthorizationPersistenceEngine.persist_restriction(
        db=db,
        task_id=task_id,
        scope_type=req.scope_type,
        tool_id=req.tool_id,
        operation=req.operation,
        target=req.target,
        reason_code=req.reason_code,
        explanation=req.explanation,
        expires_at=task.expires_at,
        created_by="USER_CONTROL_PLANE",
    )
    return {
        "restriction_id": r.restriction_id,
        "task_id": r.task_id,
        "active": r.active,
        "reason_code": r.reason_code,
    }


@router.post(
    "/tasks/{task_id}/restrictions/{restriction_id}/revoke",
    dependencies=[Depends(require_control_plane_caller)],
)
def revoke_task_restriction(task_id: str, restriction_id: str, db: DbSession) -> dict[str, Any]:
    r = AuthorizationPersistenceEngine.revoke_restriction(db, restriction_id, task_id=task_id)
    if not r:
        raise HTTPException(status_code=404, detail="Restriction not found")
    return {"restriction_id": r.restriction_id, "active": r.active}
