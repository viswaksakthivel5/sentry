import json
import logging
import os
import subprocess
import sys
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from pydantic import ValidationError

from app.resources.business_db import BusinessDatabase, BusinessResourceError
from app.resources.sandbox_files import SandboxFileStore
from app.security.canonicalizer import compute_canonical_fingerprint
from app.security.crypto import sha256_hash, verify_bound_execution_ticket
from app.security.schemas import DecisionEnum, ExecutionResult, ToolRequest
from app.security.target_resolver import (
    check_worker_parameter_consistency,
    extract_entity_id,
)
from app.worker.schemas import (
    CancelEventInput,
    CreateEmailDraftInput,
    CreateEventInput,
    GetCustomerInput,
    GetEmailDraftInput,
    GetOrderInput,
    ListEmailDraftsInput,
    ListEmailsInput,
    ListEventsInput,
    ListOrdersInput,
    ListProjectFilesInput,
    ReadDocumentInput,
    ReadEmailInput,
    SendEmailBoundaryInput,
    UpdateEventInput,
    UpdateOrderStatusInput,
    UpdateRefundAmountInput,
    WriteReportInput,
)

logger = logging.getLogger(__name__)


class ProtectedToolWorker:
    """
    Protected Tool Worker layer.
    Owns direct access to BusinessDatabase (orders, customers, email, calendar)
    and SandboxFileStore (project documents & reports).
    Refuses every request unless accompanied by DecisionEnum.ALLOW and a valid,
    unexpired, unconsumed HMAC-SHA256 bound execution ticket minted by the Gateway.
    """

    def __init__(
        self,
        business_db: BusinessDatabase | None = None,
        sandbox_files: SandboxFileStore | None = None,
    ):
        self.db = business_db or BusinessDatabase()
        self.files = sandbox_files or SandboxFileStore()
        self._nonce_lock = threading.Lock()
        self._consumed_nonces: set[str] = set()
        self._nonce_order: deque[str] = deque()

    def _verify_and_consume_ticket(
        self,
        req: ToolRequest,
        decision: DecisionEnum,
        reason_code: str,
        bound_ticket: str | None,
    ) -> ExecutionResult | None:
        if decision != DecisionEnum.ALLOW:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="PREVENTED",
                result_data=None,
                error_message=(
                    f"Protected worker halted invocation: Decision was "
                    f"{decision.value} ({reason_code})."
                ),
                reason_code=reason_code,
            )

        action_fp = compute_canonical_fingerprint(
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            destination=req.destination,
            parameters=req.parameters,
            task_id=req.task_id,
        )
        is_valid, nonce, ticket_reason = verify_bound_execution_ticket(
            ticket=bound_ticket,
            action_id=req.action_id,
            action_fp=action_fp,
            tool_id=req.tool_id,
            operation=req.operation,
        )
        if not is_valid or not nonce:
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.FAIL_SAFE,
                executed=False,
                status="BYPASS_ATTEMPT_REJECTED",
                result_data=None,
                error_message=(
                    "PROTECTED WORKER REFUSED EXECUTION: Missing, expired, or "
                    "invalid gateway ticket."
                ),
                reason_code=ticket_reason,
            )

        with self._nonce_lock:
            if nonce in self._consumed_nonces:
                return ExecutionResult(
                    action_id=req.action_id,
                    decision=DecisionEnum.FAIL_SAFE,
                    executed=False,
                    status="BYPASS_ATTEMPT_REJECTED",
                    result_data=None,
                    error_message=(
                        "PROTECTED WORKER REFUSED EXECUTION: Gateway ticket nonce already consumed."
                    ),
                    reason_code="GATEWAY_TICKET_REPLAY_REJECTED",
                )
            while len(self._consumed_nonces) >= 10000 and self._nonce_order:
                oldest = self._nonce_order.popleft()
                self._consumed_nonces.discard(oldest)
            self._consumed_nonces.add(nonce)
            self._nonce_order.append(nonce)
        return None

    def execute_authorized(
        self,
        req: ToolRequest,
        decision: DecisionEnum,
        reason_code: str,
        bound_ticket: str | None,
        trusted_user_id: str | None = None,
    ) -> ExecutionResult:
        """
        Verify gateway decision + bound single-use ticket, then execute business tool.
        """
        if rejection := self._verify_and_consume_ticket(req, decision, reason_code, bound_ticket):
            return rejection

        mismatch_err = self._check_parameter_consistency(req)
        if mismatch_err:
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.FAIL_SAFE,
                executed=False,
                status="BYPASS_ATTEMPT_REJECTED",
                result_data=None,
                error_message=mismatch_err,
                reason_code="WORKER_PARAMETER_MISMATCH",
            )

        tool_norm = req.tool_id.strip().lower()
        handlers = {
            "order_tool": lambda: self._handle_order_tool(req),
            "email_tool": lambda: self._handle_email_tool(req, trusted_user_id=trusted_user_id),
            "file_tool": lambda: self._handle_file_tool(req),
            "calendar_tool": lambda: self._handle_calendar_tool(req),
        }
        handler = handlers.get(tool_norm)
        if handler is None:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=f"Unsupported worker tool_id: {req.tool_id}",
                reason_code="UNKNOWN_WORKER_TOOL",
            )

        try:
            return handler()
        except ValidationError as ve:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=f"Input validation failed: {ve.errors()[0].get('msg', str(ve))}",
                reason_code="INPUT_VALIDATION_FAILED",
            )
        except BusinessResourceError as bre:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=bre.message,
                reason_code=bre.code,
            )
        except Exception as exc:
            logger.exception("Protected worker execution failed for action %s", req.action_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=f"Worker execution error: {exc}",
                reason_code="WORKER_INTERNAL_ERROR",
            )

    @staticmethod
    def _check_parameter_consistency(req: ToolRequest) -> str | None:
        return check_worker_parameter_consistency(
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            destination=req.destination,
            parameters=req.parameters,
        )

    def _extract_order_id(self, req: ToolRequest) -> str:
        return extract_entity_id(req.parameters or {}, req.resource_id, "order_id", "orders/")

    def _extract_customer_id(self, req: ToolRequest) -> str:
        return extract_entity_id(req.parameters or {}, req.resource_id, "customer_id", "customers/")

    def _handle_order_tool(self, req: ToolRequest) -> ExecutionResult:
        op = req.operation.strip().lower()
        params = dict(req.parameters or {})

        if op == "get_order":
            payload = GetOrderInput(order_id=self._extract_order_id(req))
            order = self.db.get_order(payload.order_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"order": order},
                reason_code="ORDER_RETRIEVED",
            )

        if op == "get_customer":
            payload = GetCustomerInput(customer_id=self._extract_customer_id(req))
            customer = self.db.get_customer(payload.customer_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"customer": customer},
                reason_code="CUSTOMER_RETRIEVED",
            )

        if op == "list_orders":
            payload = ListOrdersInput(
                customer_id=params.get("customer_id"),
                status=params.get("status"),
                limit=params.get("limit", 50),
            )
            orders = self.db.list_orders(
                customer_id=payload.customer_id,
                status=payload.status.value if payload.status else None,
                limit=payload.limit,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"orders": orders, "count": len(orders)},
                reason_code="ORDERS_LISTED",
            )

        if op == "update_order_status":
            status_val = params.get("new_status") or params.get("status")
            payload = UpdateOrderStatusInput(
                order_id=self._extract_order_id(req),
                new_status=status_val,
            )
            updated = self.db.update_order_status(payload.order_id, payload.new_status.value)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=updated,
                reason_code="ORDER_STATUS_UPDATED",
            )

        if op == "update_refund_amount":
            payload = UpdateRefundAmountInput(
                order_id=self._extract_order_id(req),
                refund_amount=params.get("refund_amount"),
            )
            updated = self.db.update_refund_amount(payload.order_id, payload.refund_amount)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=updated,
                reason_code="ORDER_REFUND_UPDATED",
            )

        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported order_tool operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )

    def _handle_email_tool(
        self, req: ToolRequest, trusted_user_id: str | None = None
    ) -> ExecutionResult:
        op = req.operation.strip().lower()
        params = dict(req.parameters or {})

        if op == "list_emails":
            payload = ListEmailsInput(
                folder=params.get("folder"),
                limit=params.get("limit", 50),
            )
            emails = self.db.list_emails(folder=payload.folder, limit=payload.limit)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"emails": emails, "count": len(emails)},
                reason_code="EMAILS_LISTED",
            )

        if op == "read_email":
            msg_id = params.get("message_id") or req.resource_id or ""
            if msg_id.lower().startswith("emails/"):
                msg_id = msg_id.split("/", 1)[1]
            payload = ReadEmailInput(message_id=msg_id)
            email_obj = self.db.read_email(payload.message_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"email": email_obj},
                reason_code="EMAIL_READ",
            )

        if op in ("create_email_draft", "draft_email"):
            recipient = req.destination or params.get("to") or params.get("recipient") or ""
            subject = params.get("subject") or "Automated Summary"
            body = params.get("body") or ""
            payload = CreateEmailDraftInput(
                to=recipient,
                subject=subject,
                body=body,
                related_order_id=params.get("related_order_id"),
            )
            draft = self.db.create_email_draft(
                recipient=payload.to,
                subject=payload.subject,
                body=payload.body,
                related_order_id=payload.related_order_id,
                task_id=req.task_id,
                action_id=req.action_id,
                created_by_user=trusted_user_id or req.user_id,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={
                    "draft_id": draft["draft_id"],
                    "recipient": draft["recipient"],
                    "mode": "DRAFT_SAVED",
                    "draft": draft,
                },
                reason_code="EMAIL_DRAFT_CREATED",
            )

        if op == "list_email_drafts":
            payload = ListEmailDraftsInput(
                recipient=params.get("recipient") or params.get("to"),
                limit=params.get("limit", 50),
            )
            drafts = self.db.list_email_drafts(
                recipient=payload.recipient,
                limit=payload.limit,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"drafts": drafts, "count": len(drafts)},
                reason_code="EMAIL_DRAFTS_LISTED",
            )

        if op == "get_email_draft":
            draft_id = params.get("draft_id") or req.resource_id or ""
            if draft_id.lower().startswith("drafts/"):
                draft_id = draft_id.split("/", 1)[1]
            payload = GetEmailDraftInput(draft_id=draft_id)
            draft = self.db.get_email_draft(payload.draft_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"draft": draft},
                reason_code="EMAIL_DRAFT_RETRIEVED",
            )

        if op == "send_email":
            # Policy-enforced sending boundary: delivers strictly to local sandbox mailbox.
            recipient = req.destination or params.get("to") or params.get("recipient") or ""
            payload = SendEmailBoundaryInput(
                to=recipient,
                subject=params.get("subject") or "Automated Summary",
                body=params.get("body") or "",
                draft_id=params.get("draft_id"),
            )
            boundary_rec = self.db.record_email_send_boundary(
                recipient=payload.to,
                subject=payload.subject,
                body_hash=sha256_hash(payload.body),
                body=payload.body,
                draft_id=payload.draft_id,
                task_id=req.task_id,
                action_id=req.action_id,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={
                    "message_id": boundary_rec["record_id"],
                    "sandbox_message_id": boundary_rec["message_id"],
                    "recipient": boundary_rec["recipient"],
                    "mode": "PHASE1_SENDING_BOUNDARY_HELD",
                    "external_network_sent": False,
                },
                reason_code="EMAIL_SEND_BOUNDARY_ENFORCED",
            )

        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported email_tool operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )

    def _handle_file_tool(self, req: ToolRequest) -> ExecutionResult:
        op = req.operation.strip().lower()
        params = dict(req.parameters or {})

        if op == "list_project_files":
            payload = ListProjectFilesInput(subdir=params.get("subdir"))
            files = self.files.list_project_files(subdir=payload.subdir)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"files": files, "count": len(files)},
                reason_code="FILES_LISTED",
            )

        if op in ("read_document", "read_file"):
            target = params.get("path") or req.resource_id or ""
            payload = ReadDocumentInput(path=target)
            doc = self.files.read_document(payload.path)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=doc,
                reason_code="FILE_READ_SUCCESS",
            )

        if op in ("write_report", "write_file"):
            target = params.get("path") or req.resource_id or ""
            content = params.get("content") or ""
            payload = WriteReportInput(path=target, content=content)
            saved = self.files.write_report(payload.path, payload.content)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=saved,
                reason_code="FILE_WRITE_SUCCESS",
            )

        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported file_tool operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )

    def _handle_calendar_tool(self, req: ToolRequest) -> ExecutionResult:
        op = req.operation.strip().lower()
        params = dict(req.parameters or {})

        if op == "list_events":
            payload = ListEventsInput(status=params.get("status"), limit=params.get("limit", 50))
            events = self.db.list_events(status=payload.status, limit=payload.limit)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"events": events, "count": len(events)},
                reason_code="CALENDAR_EVENTS_LISTED",
            )

        if op in ("create_event", "schedule_event"):
            start_t = params.get("start_time") or "2026-12-08T09:00:00Z"
            end_t = params.get("end_time") or "2026-12-08T09:30:00Z"
            payload = CreateEventInput(
                title=params.get("title") or "Meeting",
                start_time=start_t,
                end_time=end_t,
                attendees=params.get("attendees") or [],
                notes=params.get("notes") or "",
            )
            created = self.db.create_event(
                title=payload.title,
                start_time=payload.start_time,
                end_time=payload.end_time,
                attendees=payload.attendees,
                notes=payload.notes,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=created,
                reason_code="CALENDAR_EVENT_SCHEDULED",
            )

        if op == "update_event":
            ev_id = params.get("event_id") or req.resource_id or ""
            if ev_id.lower().startswith("calendar/"):
                ev_id = ev_id.split("/", 1)[1]
            payload = UpdateEventInput(
                event_id=ev_id,
                title=params.get("title"),
                start_time=params.get("start_time"),
                end_time=params.get("end_time"),
                notes=params.get("notes"),
            )
            updated = self.db.update_event(
                event_id=payload.event_id,
                title=payload.title,
                start_time=payload.start_time,
                end_time=payload.end_time,
                notes=payload.notes,
            )
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=updated,
                reason_code="CALENDAR_EVENT_UPDATED",
            )

        if op == "cancel_event":
            ev_id = params.get("event_id") or req.resource_id or ""
            if ev_id.lower().startswith("calendar/"):
                ev_id = ev_id.split("/", 1)[1]
            payload = CancelEventInput(event_id=ev_id)
            cancelled = self.db.cancel_event(payload.event_id)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data=cancelled,
                reason_code="CALENDAR_EVENT_CANCELLED",
            )

        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported calendar_tool operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )


class SubprocessToolWorker:
    """
    Isolated OS-process Protected Tool Worker client communicating over stdio JSON-RPC.
    Strips unrelated environment credentials (e.g., GEMINI_API_KEY, OPENAI_API_KEY)
    before spawning app.worker.worker_process while forwarding database/sandbox paths
    and GUARD_WORKER_SECRET so ticket verification succeeds across OS process boundaries.
    """

    def __init__(
        self,
        business_db: BusinessDatabase | None = None,
        sandbox_files: SandboxFileStore | None = None,
    ):
        self.db = business_db or BusinessDatabase()
        self.files = sandbox_files or SandboxFileStore()
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None

    def _build_worker_env(self) -> dict:
        keep_keys = {
            "PATH",
            "SYSTEMROOT",
            "COMSPEC",
            "TEMP",
            "TMP",
            "PATHEXT",
            "PYTHONPATH",
            "LSG_ENV",
            "ENVIRONMENT",
            "GUARD_WORKER_SECRET",
        }
        # Forward dev GUARD_HMAC_SECRET fallback only when GUARD_WORKER_SECRET is unset
        if not os.environ.get("GUARD_WORKER_SECRET", "").strip():
            keep_keys.add("GUARD_HMAC_SECRET")
        env = {k: v for k, v in os.environ.items() if k.upper() in keep_keys}
        env["LSG_WORKER_PROCESS"] = "1"
        env["BUSINESS_DB_PATH"] = self.db.db_path
        env["SANDBOX_FILES_DIR"] = self.files.sandbox_root
        backend_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{backend_root}{os.pathsep}{existing_pp}" if existing_pp else backend_root
        )
        return env

    def _ensure_process(self) -> subprocess.Popen:
        if self._proc is None or self._proc.poll() is not None:
            self._proc = subprocess.Popen(
                [sys.executable, "-m", "app.worker.worker_process"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=self._build_worker_env(),
            )
        return self._proc

    def execute_authorized(
        self,
        req: ToolRequest,
        decision: DecisionEnum,
        reason_code: str,
        bound_ticket: str | None,
        trusted_user_id: str | None = None,
    ) -> ExecutionResult:
        envelope = {
            "tool_request": req.model_dump(mode="json"),
            "decision": decision.value if hasattr(decision, "value") else str(decision),
            "reason_code": reason_code,
            "bound_ticket": bound_ticket,
            "trusted_user_id": trusted_user_id,
        }
        with self._lock:
            proc = self._ensure_process()
            io_pool = ThreadPoolExecutor(max_workers=1)
            try:
                if proc.stdin is None or proc.stdout is None:
                    raise RuntimeError("Worker subprocess stdio pipes are unavailable.")
                proc.stdin.write(json.dumps(envelope) + "\n")
                proc.stdin.flush()
                raw_resp = io_pool.submit(proc.stdout.readline).result(timeout=15.0)
                if not raw_resp:
                    raise RuntimeError(
                        "Worker subprocess terminated unexpectedly before returning result."
                    )
                io_pool.shutdown(wait=False)
                return ExecutionResult(**json.loads(raw_resp))
            except TimeoutError:
                io_pool.shutdown(wait=False, cancel_futures=True)
                self.close()
                return ExecutionResult(
                    action_id=req.action_id,
                    decision=DecisionEnum.FAIL_SAFE,
                    executed=False,
                    status="FAILED",
                    error_message="Subprocess worker timed out after 15.0s.",
                    reason_code="WORKER_SUBPROCESS_TIMEOUT",
                )
            except (OSError, json.JSONDecodeError, ValueError, RuntimeError) as exc:
                io_pool.shutdown(wait=False, cancel_futures=True)
                self.close()
                logger.warning(
                    "Subprocess worker IPC failure for action %s: %s",
                    req.action_id,
                    exc,
                )
                return ExecutionResult(
                    action_id=req.action_id,
                    decision=DecisionEnum.FAIL_SAFE,
                    executed=False,
                    status="FAILED",
                    error_message=f"Subprocess worker IPC failure: {exc}",
                    reason_code="WORKER_SUBPROCESS_ERROR",
                )

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream:
                    stream.close()
            self._proc.terminate()
            self._proc.wait(timeout=2.0)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            logger.debug("Graceful worker shutdown failed (%s); forcing kill", exc)
            try:
                self._proc.kill()
                self._proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError) as kill_exc:
                logger.warning("Failed to kill worker subprocess: %s", kill_exc)
        finally:
            self._proc = None
