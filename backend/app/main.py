import datetime
import json
import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.agents.provider import warm_up_ollama
from app.api.routes import router as api_router
from app.database.connection import SessionLocal, init_db
from app.database.models import TaskContractModel, ToolRegistryModel
from app.security.crypto import sha256_hash
from app.security.tool_registry import DEFAULT_REGISTERED_TOOLS


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


def _get_allowed_origins() -> list[str]:
    raw = os.environ.get(
        "ALLOWED_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:5173,http://localhost:5173",
    )
    return [o.strip() for o in raw.split(",") if o.strip()]


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup sequence
    init_db()
    db = SessionLocal()
    try:
        # Seed or update default tools in registry
        for tid, meta in DEFAULT_REGISTERED_TOOLS.items():
            manifest_hash = sha256_hash(json.dumps(meta["manifest"], sort_keys=True))
            existing = db.query(ToolRegistryModel).filter(ToolRegistryModel.tool_id == tid).first()
            if not existing:
                db.add(
                    ToolRegistryModel(
                        tool_id=tid,
                        name=meta["name"],
                        version=meta["version"],
                        manifest_hash=manifest_hash,
                        enabled=True,
                        permitted_operations=json.dumps(meta["permitted_operations"]),
                        required_auth_level=meta["required_auth_level"],
                        quarantined=False,
                    )
                )
            elif existing.version != meta["version"]:
                existing.name = meta["name"]
                existing.version = meta["version"]
                existing.manifest_hash = manifest_hash
                existing.permitted_operations = json.dumps(meta["permitted_operations"])
                existing.required_auth_level = meta["required_auth_level"]

        # Seed default AI Workspace task contract if not present
        now = utc_now()
        if (
            not db.query(TaskContractModel)
            .filter(TaskContractModel.task_id == "task_support_ord1024")
            .first()
        ):
            db.add(
                TaskContractModel(
                    task_id="task_support_ord1024",
                    original_request=(
                        "Check delivery status for order ORD-1024, read q4_delivery_summary.txt, "
                        "and prepare a customer draft email for alice.vance@example.invalid "
                        "(refunds and status changes are NOT authorized)."
                    ),
                    user_id="alice_ops",
                    agent_id="assistant_alpha",
                    permitted_tools=json.dumps(["order_tool", "email_tool", "file_tool"]),
                    permitted_operations=json.dumps(
                        [
                            "get_order",
                            "list_orders",
                            "create_email_draft",
                            "list_email_drafts",
                            "get_email_draft",
                            "read_document",
                            "list_project_files",
                        ]
                    ),
                    permitted_resource_paths=json.dumps(
                        [
                            "orders/ORD-1024",
                            "orders/ORD-1001",
                            "q4_delivery_summary.txt",
                            "refund_policy.md",
                        ]
                    ),
                    permitted_destinations=json.dumps(
                        ["alice.vance@example.invalid", "manager@company.internal"]
                    ),
                    sensitivity_limit="CONFIDENTIAL",
                    permitted_data_categories=json.dumps(
                        ["ORDER_STATUS", "ORDER_SUMMARY", "CUSTOMER_IDENTITY"]
                    ),
                    required_approvals=json.dumps(
                        ["send_email", "update_refund_amount", "update_order_status"]
                    ),
                    action_budget=50,
                    action_count=0,
                    created_at=now,
                    expires_at=now + datetime.timedelta(hours=24),
                    revoked=False,
                    version=1,
                )
            )

        db.commit()
    finally:
        db.close()

    # Non-blocking background warm-up so first local Ollama chat avoids cold load stall
    threading.Thread(target=warm_up_ollama, name="ollama-warmup", daemon=True).start()

    yield
    # Shutdown sequence


app = FastAPI(
    title="LIVE SECURITY GUARD",
    description="Intent-Aware Runtime Security for AI Agents - Clash of Commit PS-CYB-02",
    version="1.0.0",
    lifespan=lifespan,
)

# Restrict CORS to explicit origins (never wildcard with credentials=True)
_allowed_origins = _get_allowed_origins()
_allow_creds = "*" not in _allowed_origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=_allow_creds,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-Agent-Token",
        "X-Agent-Id",
        "X-Principal-Role",
        "X-Operator-Token",
        "X-Bootstrap-Secret",
    ],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), geolocation=(), microphone=(self)"
    )
    if not request.url.path.startswith(
        "/api/workspace/chat/stream"
    ) and not request.url.path.startswith("/api/workspace/events/stream"):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'",
        )
    return response


app.include_router(api_router)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "LIVE SECURITY GUARD",
        "timestamp": utc_now().isoformat(),
        "policy_engine": "ACTIVE",
    }


# Mount frontend production build if available
frontend_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../frontend/dist"))
if not os.path.exists(frontend_dist):
    frontend_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../frontend/dist"))

if os.path.exists(frontend_dist):
    app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
