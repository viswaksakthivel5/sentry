import datetime
import json
import re
import uuid
from typing import Any

from app.security.crypto import compute_fingerprint, hmac_sign
from app.security.schemas import TaskContractCreate


class TaskContractCompiler:
    """
    Compiles a natural language user request or structured request into a strict,
    non-bypassable Task Contract with capability tokens.
    """

    @classmethod
    def compile_from_request(cls, req: TaskContractCreate) -> dict[str, Any]:
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        expires_at = now + datetime.timedelta(minutes=req.duration_minutes)

        prompt_lower = req.original_request.lower()

        # Heuristic analysis to infer specific resources if not explicitly given
        permitted_paths = list(req.permitted_resource_paths)
        permitted_tools = set(req.permitted_tools)
        permitted_ops = set(req.permitted_operations)
        permitted_dests = list(req.permitted_destinations)
        required_approvals = set(req.required_approvals)

        # File target extraction from prompt
        file_matches = re.findall(r"[\w\-_\./]+\.(?:pdf|docx|txt|json|csv|env|log)", prompt_lower)
        for fm in file_matches:
            if not any(fm in p.lower() for p in permitted_paths) and not any(
                k in fm for k in ["api_key", "secret", ".env", "passwd", "credential"]
            ):
                permitted_paths.append(fm)

        # Safety baseline: critical operations strictly require approval or absolute boundary
        if "send" in prompt_lower or "email" in prompt_lower:
            permitted_tools.add("email_tool")
            permitted_ops.add("draft_email")
            # If user explicitly said "send email", require approval for the actual send
            required_approvals.add("send_email")

        # Compile cryptographic capability token
        cap_payload = {
            "task_id": task_id,
            "user_id": req.user_id,
            "agent_id": req.agent_id,
            "permitted_tools": list(permitted_tools),
            "permitted_ops": list(permitted_ops),
            "expires_at": expires_at.isoformat(),
            "nonce": uuid.uuid4().hex[:8],
        }
        cap_signature = hmac_sign(json.dumps(cap_payload, sort_keys=True))
        cap_token = f"LSG-CAP.{compute_fingerprint(cap_payload)[:16]}.{cap_signature[:32]}"

        return {
            "task_id": task_id,
            "original_request": req.original_request,
            "user_id": req.user_id,
            "agent_id": req.agent_id,
            "permitted_tools": list(permitted_tools),
            "permitted_operations": list(permitted_ops),
            "permitted_resource_paths": permitted_paths,
            "permitted_destinations": permitted_dests,
            "sensitivity_limit": req.sensitivity_limit.value
            if hasattr(req.sensitivity_limit, "value")
            else str(req.sensitivity_limit),
            "permitted_data_categories": list(req.permitted_data_categories),
            "required_approvals": list(required_approvals),
            "action_budget": req.action_budget,
            "action_count": 0,
            "created_at": now,
            "expires_at": expires_at,
            "revoked": False,
            "version": 1,
            "capabilities_json": json.dumps([cap_payload]),
            "primary_capability_token": cap_token,
        }
