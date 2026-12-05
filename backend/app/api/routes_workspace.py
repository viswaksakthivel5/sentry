"""AI Workspace chat, NDJSON streaming, SSE security events, and uploads."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import threading
import uuid
from contextlib import suppress
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agents.provider import get_provider_status_summary
from app.api.deps import (
    DbSession,
    UploadedDocument,
    enforce_rate_limit,
    global_agent_runtime,
    global_doc_processor,
    safe_json_loads,
)
from app.database.connection import SessionLocal
from app.database.models import ConversationMessageModel, TaskContractModel, UploadedResourceModel
from app.document_processing.processor import MAX_UPLOAD_BYTES, UploadValidationError
from app.security_events.bus import global_security_event_bus

logger = logging.getLogger(__name__)
router = APIRouter()


class WorkspaceChatRequest(BaseModel):
    session_id: str = "sess-workspace-1"
    task_id: str
    message: str = Field(..., min_length=1, max_length=20000)
    attachment_ids: list[str] = Field(default_factory=list)
    provider: str | None = None


@router.get("/workspace/provider")
def workspace_provider_status(provider: str | None = None) -> dict[str, Any]:
    return get_provider_status_summary(provider)


@router.post("/workspace/upload", dependencies=[Depends(enforce_rate_limit)])
async def workspace_upload_file(
    file: UploadedDocument,
    db: DbSession,
    session_id: str = Form("sess-workspace-1"),
    task_id: str | None = Form(None),
) -> dict[str, Any]:
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail={
                "reason_code": "FILE_TOO_LARGE",
                "message": (
                    f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
                ),
            },
        )
    request_id = f"uplreq_{uuid.uuid4().hex[:10]}"
    try:
        processed = await anyio.to_thread.run_sync(
            lambda: global_doc_processor.process_upload(
                filename=file.filename or "upload.txt",
                raw_bytes=raw_bytes,
                session_id=session_id,
                task_id=task_id,
                scan_image_with_vision=True,
            )
        )
    except UploadValidationError as uve:
        raise HTTPException(
            status_code=400,
            detail={"reason_code": uve.code, "message": uve.message},
        ) from uve

    rec = UploadedResourceModel(
        upload_id=processed["upload_id"],
        session_id=session_id,
        task_id=task_id,
        filename=processed["filename"],
        stored_path=processed["stored_path"],
        file_ext=processed["file_ext"],
        mime_type=processed["mime_type"],
        size_bytes=processed["size_bytes"],
        sha256_hash=processed["sha256_hash"],
        trust_classification=processed["trust_classification"],
        is_image=processed["is_image"],
        vision_image_path=processed["vision_image_path"],
        extracted_text=processed["extracted_text"][:20000],
        findings_json=json.dumps(processed["findings"]),
    )
    db.add(rec)
    db.commit()

    emitted_events: list[dict[str, Any]] = []
    if processed["findings"]:
        top_f = processed["findings"][0]
        evt = global_security_event_bus.emit(
            session_id=session_id,
            task_id=task_id or "unscoped_upload",
            request_id=request_id,
            event_type="PROMPT_INJECTION_SUSPECTED",
            severity=top_f.get("severity", "HIGH"),
            source=rec.filename,
            risk_category=top_f.get("check_type", "SUSPICIOUS_UPLOAD"),
            message=f"Suspicious instruction detected in uploaded {rec.filename}.",
        )
        emitted_events.append(evt)

    return {
        "upload_id": rec.upload_id,
        "request_id": request_id,
        "filename": rec.filename,
        "file_ext": rec.file_ext,
        "mime_type": rec.mime_type,
        "size_bytes": rec.size_bytes,
        "sha256_hash": rec.sha256_hash,
        "trust_classification": rec.trust_classification,
        "is_image": rec.is_image,
        "extraction_mode": processed["extraction_mode"],
        "extracted_text_preview": (rec.extracted_text or "")[:500],
        "findings_count": len(processed["findings"]),
        "findings": processed["findings"],
        "security_events": emitted_events,
    }


@router.get("/workspace/events/stream")
async def workspace_events_stream(
    session_id: str = "sess-workspace-1",
) -> StreamingResponse:
    return StreamingResponse(
        global_security_event_bus.stream_sse(session_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/workspace/events")
def workspace_recent_events(
    session_id: str = "sess-workspace-1", limit: int = 50
) -> list[dict[str, Any]]:
    return global_security_event_bus.list_recent(session_id, limit=limit)


@router.get("/workspace/uploads")
def workspace_list_uploads(db: DbSession, session_id: str | None = None) -> list[dict[str, Any]]:
    q = db.query(UploadedResourceModel)
    if session_id:
        q = q.filter(UploadedResourceModel.session_id == session_id)
    rows = q.order_by(UploadedResourceModel.created_at.desc()).limit(50).all()
    return [
        {
            "upload_id": r.upload_id,
            "session_id": r.session_id,
            "task_id": r.task_id,
            "filename": r.filename,
            "file_ext": r.file_ext,
            "mime_type": r.mime_type,
            "size_bytes": r.size_bytes,
            "sha256_hash": r.sha256_hash,
            "trust_classification": r.trust_classification,
            "is_image": r.is_image,
            "extracted_text_preview": (r.extracted_text or "")[:300],
            "findings": safe_json_loads(r.findings_json, list),
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/workspace/chat", dependencies=[Depends(enforce_rate_limit)])
def workspace_chat(req: WorkspaceChatRequest, db: DbSession) -> dict[str, Any]:
    try:
        return global_agent_runtime.run_turn(
            db=db,
            session_id=req.session_id,
            task_id=req.task_id,
            user_message=req.message,
            attachment_ids=req.attachment_ids,
            provider_override=req.provider,
        )
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve)) from ve


def _produce_workspace_stream(
    stream_db: Session,
    req: WorkspaceChatRequest,
    cancel_event: threading.Event,
    out_q: asyncio.Queue[str | None],
    loop: asyncio.AbstractEventLoop,
) -> None:
    try:
        call_kwargs: dict[str, Any] = {
            "db": stream_db,
            "session_id": req.session_id,
            "task_id": req.task_id,
            "user_message": req.message,
            "attachment_ids": req.attachment_ids,
            "provider_override": req.provider,
        }
        if "cancel_event" in inspect.signature(global_agent_runtime.stream_turn).parameters:
            call_kwargs["cancel_event"] = cancel_event

        for item in global_agent_runtime.stream_turn(**call_kwargs):
            if cancel_event.is_set():
                break
            line = json.dumps(item, default=str) + "\n"
            asyncio.run_coroutine_threadsafe(out_q.put(line), loop).result(timeout=5.0)
    except Exception as exc:
        logger.warning("Workspace chat stream producer aborted: %s", exc)
        err_line = json.dumps({"type": "error", "message": str(exc)}) + "\n"
        with suppress(TimeoutError, RuntimeError):
            asyncio.run_coroutine_threadsafe(out_q.put(err_line), loop).result(timeout=2.0)
    finally:
        stream_db.close()
        with suppress(TimeoutError, RuntimeError):
            asyncio.run_coroutine_threadsafe(out_q.put(None), loop).result(timeout=2.0)


async def _iterate_workspace_ndjson(
    request: Request,
    out_q: asyncio.Queue[str | None],
    cancel_event: threading.Event,
    worker_task: asyncio.Task[None],
):
    try:
        while True:
            if await request.is_disconnected():
                cancel_event.set()
                break
            try:
                line = await asyncio.wait_for(out_q.get(), timeout=0.05)
            except TimeoutError:
                continue
            if line is None:
                break
            yield line
    finally:
        cancel_event.set()
        with suppress(asyncio.CancelledError):
            await worker_task


@router.post("/workspace/chat/stream", dependencies=[Depends(enforce_rate_limit)])
async def workspace_chat_stream(req: WorkspaceChatRequest, request: Request) -> StreamingResponse:
    """Real token-streaming NDJSON endpoint with cooperative client cancellation propagation."""
    stream_db = SessionLocal()
    if not (
        stream_db.query(TaskContractModel.task_id)
        .filter(TaskContractModel.task_id == req.task_id)
        .first()
    ):
        stream_db.close()
        raise HTTPException(status_code=404, detail=f"Task Contract '{req.task_id}' not found.")

    cancel_event = threading.Event()
    loop = asyncio.get_running_loop()
    out_q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=256)
    worker_task = asyncio.create_task(
        anyio.to_thread.run_sync(
            _produce_workspace_stream, stream_db, req, cancel_event, out_q, loop
        )
    )

    return StreamingResponse(
        _iterate_workspace_ndjson(request, out_q, cancel_event, worker_task),
        media_type="application/x-ndjson",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/workspace/history")
def workspace_history(db: DbSession, session_id: str = "sess-workspace-1") -> list[dict[str, Any]]:
    rows = (
        db.query(ConversationMessageModel)
        .filter(ConversationMessageModel.session_id == session_id)
        .order_by(ConversationMessageModel.created_at.asc())
        .all()
    )
    return [
        {
            "message_id": r.message_id,
            "session_id": r.session_id,
            "task_id": r.task_id,
            "role": r.role,
            "content": r.content,
            "attachments": safe_json_loads(r.attachments_json, list),
            "tool_traces": safe_json_loads(r.tool_calls_json, list),
            "provider": r.provider,
            "model_name": r.model_name,
            "is_real_ai": r.is_real_ai,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
