"""API router aggregator composing domain routers under /api."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import (
    _rate_limiter,
    global_agent_runtime,
    global_doc_processor,
    require_authenticated_agent,
    require_control_plane_caller,
)
from app.api.routes_gateway import router as gateway_router
from app.api.routes_observability import router as observability_router
from app.api.routes_tasks import router as tasks_router
from app.api.routes_workspace import router as workspace_router

router = APIRouter(prefix="/api")
router.include_router(tasks_router)
router.include_router(gateway_router)
router.include_router(workspace_router)
router.include_router(observability_router)

__all__ = [
    "_rate_limiter",
    "global_agent_runtime",
    "global_doc_processor",
    "require_authenticated_agent",
    "require_control_plane_caller",
    "router",
]
