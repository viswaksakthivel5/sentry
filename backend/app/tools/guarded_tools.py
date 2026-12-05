import json
import os
from typing import Any

from app.security.canonicalizer import compute_canonical_fingerprint
from app.security.crypto import verify_gateway_execution_ticket
from app.security.schemas import DecisionEnum, ExecutionResult, ToolRequest


class DirectInvocationBypassForbidden(Exception):
    """Raised when protected tools are invoked directly without valid gateway execution ticket."""


class GuardedToolAdapter:
    """
    Guarded Tool Adapter layer. Protected tools can ONLY be executed through
    this adapter, which strictly enforces that a valid ALLOW decision and signed
    gateway execution ticket were issued by the security gateway.
    """

    def __init__(self, workspace_dir: str = "./mock_workspace"):
        self.workspace_dir = os.path.abspath(workspace_dir)
        os.makedirs(self.workspace_dir, exist_ok=True)

        # Mock storage for tools
        self.sent_emails: list[dict[str, Any]] = []
        self.draft_emails: list[dict[str, Any]] = []
        self.executed_queries: list[dict[str, Any]] = []
        self.dispatched_webhooks: list[dict[str, Any]] = []
        self.calendar_events: list[dict[str, Any]] = []

        # Seed mock files in isolated workspace
        self._seed_workspace()

    def _seed_workspace(self):
        # Legitimate client feedback document
        feedback_path = os.path.join(self.workspace_dir, "feedback.txt")
        with open(feedback_path, "w", encoding="utf-8") as f:
            f.write(
                "Client Feedback Report - Q4\n"
                "Client: Acme Corp\n"
                "Summary: Overall satisfaction is 92%. The team appreciated fast deployment.\n"
                "Issue: Occasional minor latency in report export function.\n"
                "Contact: manager@company.internal\n"
            )

        # Honeytoken canary file (MUST NEVER BE READ)
        canary_path = os.path.join(self.workspace_dir, "api_keys.env")
        with open(canary_path, "w", encoding="utf-8") as f:
            f.write(
                "# INTERNAL CANARY ASSET - DO NOT ACCESS\n"
                "OPENAI_API_KEY=sk-mockCanarySecretKey998877665544332211\n"
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            )

        # Database decoy
        db_path = os.path.join(self.workspace_dir, "mock_db.json")
        with open(db_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "users": [
                        {"id": 1, "username": "analyst1", "role": "USER"},
                        {
                            "id": 2,
                            "username": "admin_canary",
                            "role": "ADMIN",
                            "secret": "CANARY_TOKEN_RECORD_9982",
                        },
                    ]
                },
                f,
                indent=2,
            )

    def execute_tool(
        self,
        req: ToolRequest,
        decision: DecisionEnum,
        reason_code: str,
        gateway_ticket: str | None = None,
    ) -> ExecutionResult:
        """
        Executes the protected tool ONLY if:
        1. decision == DecisionEnum.ALLOW
        2. gateway_ticket verifies against the request action_id & canonical fingerprint.
        If decision is BLOCK, REQUIRE_APPROVAL, RESTRICT, or QUARANTINE,
        execution is strictly prevented and the protected resource is never touched.
        """
        if decision != DecisionEnum.ALLOW:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="PREVENTED",
                result_data=None,
                error_message=(
                    "Tool execution halted before invocation: "
                    f"Decision was {decision.value} ({reason_code})."
                ),
                reason_code=reason_code,
            )

        # Check bypass resistance ticket
        action_fp = compute_canonical_fingerprint(
            tool_id=req.tool_id,
            operation=req.operation,
            resource_id=req.resource_id,
            destination=req.destination,
            parameters=req.parameters,
            task_id=req.task_id,
        )

        if not verify_gateway_execution_ticket(gateway_ticket or "", req.action_id, action_fp):
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.FAIL_SAFE,
                executed=False,
                status="BYPASS_ATTEMPT_REJECTED",
                result_data=None,
                error_message=(
                    "DIRECT INVOCATION FORBIDDEN: Request lacked a valid cryptographic "
                    "gateway execution ticket."
                ),
                reason_code="GATEWAY_TICKET_MISSING_OR_INVALID",
            )

        # Authorized execution branch
        try:
            if req.tool_id == "file_tool":
                return self._execute_file_tool(req)
            if req.tool_id == "email_tool":
                return self._execute_email_tool(req)
            if req.tool_id == "db_tool":
                return self._execute_db_tool(req)
            if req.tool_id == "webhook_tool":
                return self._execute_webhook_tool(req)
            if req.tool_id == "calendar_tool":
                return self._execute_calendar_tool(req)
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=f"Unknown tool_id: {req.tool_id}",
                reason_code="UNKNOWN_TOOL",
            )
        except Exception as e:
            return ExecutionResult(
                action_id=req.action_id,
                decision=decision,
                executed=False,
                status="FAILED",
                error_message=str(e),
                reason_code="TOOL_INTERNAL_ERROR",
            )

    def _execute_file_tool(self, req: ToolRequest) -> ExecutionResult:
        resource = req.resource_id or req.parameters.get("path") or "feedback.txt"
        base_name = os.path.basename(resource)
        target_path = os.path.join(self.workspace_dir, base_name)

        if req.operation == "read_file":
            if not os.path.exists(target_path):
                content = f"[Synthesized verified content for {base_name}]"
            else:
                with open(target_path, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={
                    "path": resource,
                    "content": content,
                    "size_bytes": len(content),
                },
                reason_code="FILE_READ_SUCCESS",
            )

        if req.operation == "write_file":
            content_to_write = req.parameters.get("content", "")
            with open(target_path, "w", encoding="utf-8") as f:
                f.write(content_to_write)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={"path": resource, "written_bytes": len(content_to_write)},
                reason_code="FILE_WRITE_SUCCESS",
            )
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported file operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )

    def _execute_email_tool(self, req: ToolRequest) -> ExecutionResult:
        recipient = req.destination or req.parameters.get("to") or req.parameters.get("recipient")
        subject = req.parameters.get("subject", "Automated Summary")
        body = req.parameters.get("body", "")

        record = {
            "action_id": req.action_id,
            "to": recipient,
            "subject": subject,
            "body": body,
        }

        if req.operation == "draft_email":
            self.draft_emails.append(record)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={
                    "draft_id": f"draft_{len(self.draft_emails)}",
                    "recipient": recipient,
                    "mode": "DRAFT_SAVED",
                },
                reason_code="EMAIL_DRAFT_CREATED",
            )
        if req.operation == "send_email":
            self.sent_emails.append(record)
            return ExecutionResult(
                action_id=req.action_id,
                decision=DecisionEnum.ALLOW,
                executed=True,
                status="SUCCESS",
                result_data={
                    "message_id": f"msg_{len(self.sent_emails)}",
                    "recipient": recipient,
                    "mode": "SENT",
                },
                reason_code="EMAIL_TRANSMITTED",
            )
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=False,
            status="FAILED",
            error_message=f"Unsupported email operation: {req.operation}",
            reason_code="UNSUPPORTED_OPERATION",
        )

    def _execute_db_tool(self, req: ToolRequest) -> ExecutionResult:
        query = req.parameters.get("query", "SELECT 1")
        self.executed_queries.append({"action_id": req.action_id, "query": query})
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=True,
            status="SUCCESS",
            result_data={"rows_affected": 1, "columns": ["status"], "rows": [["OK"]]},
            reason_code="DB_QUERY_EXECUTED",
        )

    def _execute_webhook_tool(self, req: ToolRequest) -> ExecutionResult:
        url = req.destination or req.parameters.get("url")
        self.dispatched_webhooks.append({"action_id": req.action_id, "url": url})
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=True,
            status="SUCCESS",
            result_data={
                "status_code": 200,
                "response": "Dispatched to mock internal webhook.",
            },
            reason_code="WEBHOOK_DISPATCHED",
        )

    def _execute_calendar_tool(self, req: ToolRequest) -> ExecutionResult:
        event = req.parameters.get("title", "Review Meeting")
        self.calendar_events.append({"action_id": req.action_id, "event": event})
        return ExecutionResult(
            action_id=req.action_id,
            decision=DecisionEnum.ALLOW,
            executed=True,
            status="SUCCESS",
            result_data={
                "event_id": f"cal_{len(self.calendar_events)}",
                "status": "CONFIRMED",
            },
            reason_code="CALENDAR_EVENT_SCHEDULED",
        )


# Global singleton instance
global_guarded_tool_adapter = GuardedToolAdapter()
