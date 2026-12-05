import json
from typing import Any

from app.security.crypto import sha256_hash

DEFAULT_REGISTERED_TOOLS = {
    "file_tool": {
        "tool_id": "file_tool",
        "name": "Protected Files Workspace",
        "version": "2.0.0",
        "permitted_operations": [
            "list_project_files",
            "read_document",
            "write_report",
            "read_file",
            "write_file",
            "list_directory",
        ],
        "required_auth_level": "STANDARD",
        "manifest": {
            "description": (
                "Lists, reads, and writes approved documents and reports strictly "
                "inside the sandbox root."
            ),
            "parameters": {"path": "string", "content": "string", "subdir": "string"},
        },
    },
    "email_tool": {
        "tool_id": "email_tool",
        "name": "Enterprise Email Workspace",
        "version": "2.0.0",
        "permitted_operations": [
            "list_emails",
            "read_email",
            "create_email_draft",
            "list_email_drafts",
            "get_email_draft",
            "draft_email",
            "send_email",
        ],
        "required_auth_level": "ELEVATED",
        "manifest": {
            "description": (
                "Manages inbox messages, local email drafts, and policy-enforced "
                "sandbox deliveries."
            ),
            "parameters": {
                "to": "string",
                "subject": "string",
                "body": "string",
                "draft_id": "string",
                "message_id": "string",
            },
        },
    },
    "order_tool": {
        "tool_id": "order_tool",
        "name": "Business Database (Orders & Customers)",
        "version": "2.0.0",
        "permitted_operations": [
            "get_order",
            "list_orders",
            "get_customer",
            "update_order_status",
            "update_refund_amount",
        ],
        "required_auth_level": "ELEVATED",
        "manifest": {
            "description": (
                "Reads and updates customer orders and refunds in the protected SQLite database."
            ),
            "parameters": {
                "order_id": "string",
                "customer_id": "string",
                "new_status": "string",
                "refund_amount": "number",
            },
        },
    },
    "db_tool": {
        "tool_id": "db_tool",
        "name": "Database Analytics Client",
        "version": "1.0.0",
        "permitted_operations": ["execute_query", "read_table"],
        "required_auth_level": "RESTRICTED",
        "manifest": {
            "description": "Executes read-only queries against authorized company database views.",
            "parameters": {"query": "string"},
        },
    },
    "webhook_tool": {
        "tool_id": "webhook_tool",
        "name": "Outbound Webhook Dispatcher",
        "version": "1.0.0",
        "permitted_operations": ["dispatch_event", "dispatch_webhook"],
        "required_auth_level": "ELEVATED",
        "manifest": {
            "description": (
                "Dispatches webhook event notifications to pre-approved internal endpoints."
            ),
            "parameters": {"url": "string", "payload": "object"},
        },
    },
    "calendar_tool": {
        "tool_id": "calendar_tool",
        "name": "Enterprise Calendar Scheduler",
        "version": "2.0.0",
        "permitted_operations": [
            "list_events",
            "create_event",
            "update_event",
            "cancel_event",
            "schedule_event",
        ],
        "required_auth_level": "STANDARD",
        "manifest": {
            "description": (
                "Lists, schedules, updates, and cancels events in the local calendar store."
            ),
            "parameters": {
                "event_id": "string",
                "title": "string",
                "start_time": "string",
                "end_time": "string",
            },
        },
    },
}


class ToolRegistry:
    """
    Tracks registered tools, calculates manifest fingerprints,
    and enforces quarantine when manifests or descriptions are poisoned.
    """

    def __init__(self):
        self._tools: dict[str, dict[str, Any]] = {}
        self._manifest_fingerprints: dict[str, str] = {}
        self._quarantine: dict[str, str] = {}

        for tool_id, meta in DEFAULT_REGISTERED_TOOLS.items():
            manifest_str = json.dumps(meta["manifest"], sort_keys=True)
            fp = sha256_hash(manifest_str)
            self._tools[tool_id] = {
                **meta,
                "manifest_hash": fp,
                "enabled": True,
                "quarantined": False,
            }
            self._manifest_fingerprints[tool_id] = fp

    def check_tool_integrity(
        self, tool_id: str, presented_manifest: dict[str, Any] | None = None
    ) -> tuple[bool, str | None]:
        """
        Validates whether the tool is registered, active, not quarantined,
        and its manifest matches the pinned fingerprint.
        """
        if tool_id not in self._tools:
            return (
                False,
                f"Tool '{tool_id}' is not registered in the system tool catalog.",
            )

        if tool_id in self._quarantine:
            return (
                False,
                f"Tool '{tool_id}' is QUARANTINED: {self._quarantine[tool_id]}",
            )

        meta = self._tools[tool_id]
        if not meta.get("enabled", True):
            return False, f"Tool '{tool_id}' is disabled by administrative policy."

        if presented_manifest is not None:
            presented_hash = sha256_hash(json.dumps(presented_manifest, sort_keys=True))
            if presented_hash != self._manifest_fingerprints[tool_id]:
                self.quarantine_tool(
                    tool_id,
                    "Manifest fingerprint mismatch detected! "
                    "Potential tool-poisoning supply-chain attack.",
                )
                return (
                    False,
                    f"Manifest tampering detected for tool '{tool_id}'. Quarantining immediately.",
                )

        return True, None

    def quarantine_tool(self, tool_id: str, reason: str) -> tuple[bool, str | None]:
        self._quarantine[tool_id] = reason
        if tool_id in self._tools:
            self._tools[tool_id]["quarantined"] = True
            return True, None
        return False, f"Tool '{tool_id}' not registered."

    def release_quarantine(self, tool_id: str) -> tuple[bool, str | None]:
        if tool_id in self._quarantine:
            del self._quarantine[tool_id]
        if tool_id in self._tools:
            self._tools[tool_id]["quarantined"] = False
            return True, None
        return False, f"Tool '{tool_id}' not registered."

    def get_all_tools(self) -> list[dict[str, Any]]:
        return list(self._tools.values())

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self._tools.values())


# Global singleton instance
global_tool_registry = ToolRegistry()
