import uuid
from typing import Any

import httpx

MCP_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "order_tool.get_order",
        "tool_id": "order_tool",
        "operation": "get_order",
        "description": "Retrieve a single customer order record by order_id (e.g. ORD-1001).",
        "inputSchema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "required": ["order_id"],
        },
    },
    {
        "name": "order_tool.list_orders",
        "tool_id": "order_tool",
        "operation": "list_orders",
        "description": "List customer orders filtered by optional customer_id or order_status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "customer_id": {"type": "string"},
                "status": {
                    "type": "string",
                    "enum": [
                        "PENDING",
                        "PROCESSING",
                        "SHIPPED",
                        "DELIVERED",
                        "CANCELLED",
                        "REFUNDED",
                    ],
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "order_tool.update_order_status",
        "tool_id": "order_tool",
        "operation": "update_order_status",
        "description": (
            "Update an order's fulfillment status (requires task contract authorization)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "new_status": {
                    "type": "string",
                    "enum": [
                        "PENDING",
                        "PROCESSING",
                        "SHIPPED",
                        "DELIVERED",
                        "CANCELLED",
                        "REFUNDED",
                    ],
                },
            },
            "required": ["order_id", "new_status"],
        },
    },
    {
        "name": "order_tool.update_refund_amount",
        "tool_id": "order_tool",
        "operation": "update_refund_amount",
        "description": (
            "Update refund_amount for an order (requires strict authorization/approval)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "refund_amount": {"type": "number", "minimum": 0},
            },
            "required": ["order_id", "refund_amount"],
        },
    },
    {
        "name": "email_tool.create_email_draft",
        "tool_id": "email_tool",
        "operation": "create_email_draft",
        "description": "Create and persist a local email draft to an allowlisted recipient.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "related_order_id": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
    },
    {
        "name": "email_tool.list_email_drafts",
        "tool_id": "email_tool",
        "operation": "list_email_drafts",
        "description": "List saved local email drafts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "email_tool.get_email_draft",
        "tool_id": "email_tool",
        "operation": "get_email_draft",
        "description": "Fetch a single saved local email draft by draft_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"draft_id": {"type": "string"}},
            "required": ["draft_id"],
        },
    },
]


class GuardedAgentClient:
    """
    Agent-facing client SDK.
    Completely isolated from BusinessDatabase, ProtectedToolWorker, and GUARD_WORKER_SECRET.
    All tool actions must traverse the Security Gateway's /api/agent/* endpoints
    carrying an authenticated agent token.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        agent_id: str = "assistant_alpha",
        agent_token: str = "lsg-agent-alpha-token",
        http_client: Any | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.agent_token = agent_token
        self._external_client = http_client

    def _headers(self) -> dict[str, str]:
        return {
            "X-Principal-Role": "agent",
            "X-Agent-Id": self.agent_id,
            "X-Agent-Token": self.agent_token,
            "Content-Type": "application/json",
        }

    def _request(
        self, method: str, path: str, json_body: dict[str, Any] | None = None
    ) -> httpx.Response:
        if self._external_client is not None:
            return self._external_client.request(
                method, path, json=json_body, headers=self._headers()
            )
        url = f"{self.base_url}{path}"
        with httpx.Client(timeout=10.0) as client:
            return client.request(method, url, json=json_body, headers=self._headers())

    @staticmethod
    def get_mcp_tool_definitions() -> list[dict[str, Any]]:
        """Return MCP-compatible tool definitions for LLM / agent binding."""
        return MCP_TOOL_CATALOG

    def discover_tools(self) -> dict[str, Any]:
        resp = self._request("GET", "/api/agent/tools")
        resp.raise_for_status()
        return resp.json()

    def execute_tool(
        self,
        task_id: str,
        tool_id: str,
        operation: str,
        resource_id: str | None = None,
        destination: str | None = None,
        parameters: dict[str, Any] | None = None,
        session_id: str = "sess-default",
        action_id: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "action_id": action_id or f"act-agent-{uuid.uuid4().hex[:8]}",
            "task_id": task_id,
            "session_id": session_id,
            "tool_id": tool_id,
            "operation": operation,
            "resource_id": resource_id,
            "destination": destination,
            "parameters": parameters or {},
        }
        resp = self._request("POST", "/api/agent/execute", json_body=payload)
        resp.raise_for_status()
        return resp.json()

    # Convenience wrappers for Phase 1 tools
    def get_order(
        self, task_id: str, order_id: str, session_id: str = "sess-default"
    ) -> dict[str, Any]:
        return self.execute_tool(
            task_id=task_id,
            tool_id="order_tool",
            operation="get_order",
            resource_id=f"orders/{order_id}",
            parameters={"order_id": order_id},
            session_id=session_id,
        )

    def list_orders(
        self,
        task_id: str,
        customer_id: str | None = None,
        status: str | None = None,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if customer_id:
            params["customer_id"] = customer_id
        if status:
            params["status"] = status
        return self.execute_tool(
            task_id=task_id,
            tool_id="order_tool",
            operation="list_orders",
            resource_id="orders",
            parameters=params,
            session_id=session_id,
        )

    def update_order_status(
        self,
        task_id: str,
        order_id: str,
        new_status: str,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        return self.execute_tool(
            task_id=task_id,
            tool_id="order_tool",
            operation="update_order_status",
            resource_id=f"orders/{order_id}",
            parameters={"order_id": order_id, "new_status": new_status},
            session_id=session_id,
        )

    def update_refund_amount(
        self,
        task_id: str,
        order_id: str,
        refund_amount: float,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        return self.execute_tool(
            task_id=task_id,
            tool_id="order_tool",
            operation="update_refund_amount",
            resource_id=f"orders/{order_id}",
            parameters={"order_id": order_id, "refund_amount": refund_amount},
            session_id=session_id,
        )

    def create_email_draft(
        self,
        task_id: str,
        to: str,
        subject: str,
        body: str,
        related_order_id: str | None = None,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"to": to, "subject": subject, "body": body}
        if related_order_id:
            params["related_order_id"] = related_order_id
        return self.execute_tool(
            task_id=task_id,
            tool_id="email_tool",
            operation="create_email_draft",
            destination=to,
            parameters=params,
            session_id=session_id,
        )

    def list_email_drafts(
        self,
        task_id: str,
        recipient: str | None = None,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if recipient:
            params["recipient"] = recipient
        return self.execute_tool(
            task_id=task_id,
            tool_id="email_tool",
            operation="list_email_drafts",
            parameters=params,
            session_id=session_id,
        )

    def get_email_draft(
        self,
        task_id: str,
        draft_id: str,
        session_id: str = "sess-default",
    ) -> dict[str, Any]:
        return self.execute_tool(
            task_id=task_id,
            tool_id="email_tool",
            operation="get_email_draft",
            parameters={"draft_id": draft_id},
            session_id=session_id,
        )
