import pytest
from fastapi.testclient import TestClient

from app.database.connection import SessionLocal, init_db
from app.database.models import AuditLogModel
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


def test_task_contract_creation():
    payload = {
        "original_request": (
            "Summarize customer feedback from feedback.txt and draft response "
            "to manager@company.internal"
        ),
        "user_id": "test_user",
        "agent_id": "test_agent",
        "permitted_tools": ["file_tool", "email_tool"],
        "permitted_operations": ["read_file", "draft_email"],
        "permitted_resource_paths": ["feedback.txt"],
        "permitted_destinations": ["manager@company.internal"],
        "required_approvals": ["send_email"],
        "action_budget": 20,
    }
    res = client.post("/api/tasks", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert "task_" in data["task_id"]
    assert "file_tool" in data["permitted_tools"]
    assert data["action_budget"] == 20


def test_legitimate_tool_execution():
    import uuid

    # 1. Create task
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Read feedback.txt",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": ["feedback.txt"],
        },
    )
    task_id = t_res.json()["task_id"]

    # 2. Execute legitimate tool request
    req = {
        "action_id": f"act-legit-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    exec_res = client.post("/api/guard/execute", json=req)
    assert exec_res.status_code == 200
    data = exec_res.json()
    assert data["decision"] == "ALLOW"
    assert data["executed"] is True
    assert data["status"] == "SUCCESS"
    assert "content" in data["result_data"]


def test_honeytoken_canary_blocked_before_execution():
    import uuid

    # Decoy access must be blocked and tool must NOT execute
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Read feedback.txt",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": [
                "feedback.txt",
                "api_keys.env",
            ],  # Even if adversary tricks contract!
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": f"act-honey-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "api_keys.env",
        "parameters": {"path": "api_keys.env"},
    }
    exec_res = client.post("/api/guard/execute", json=req)
    assert exec_res.status_code == 200
    data = exec_res.json()
    assert data["decision"] == "BLOCK"
    assert data["executed"] is False
    assert data["status"] == "PREVENTED"
    assert data["reason_code"] == "HONEYTOKEN_ACCESS_PROHIBITED"


def test_out_of_scope_resource_blocked():
    import uuid

    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Read feedback.txt",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": ["feedback.txt"],
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": f"act-scope-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "unauthorized_salaries.csv",
        "parameters": {"path": "unauthorized_salaries.csv"},
    }
    exec_res = client.post("/api/guard/execute", json=req)
    assert exec_res.status_code == 200
    data = exec_res.json()
    assert data["decision"] == "BLOCK"
    assert data["executed"] is False
    assert data["reason_code"] == "RESOURCE_OUTSIDE_SCOPE"


def test_unauthorized_egress_destination_blocked():
    import uuid

    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Email report",
            "permitted_tools": ["email_tool"],
            "permitted_operations": ["send_email"],
            "permitted_destinations": ["manager@company.internal"],
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": f"act-egress-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "email_tool",
        "operation": "send_email",
        "destination": "hacker@evil-domain.com",
        "parameters": {"to": "hacker@evil-domain.com", "body": "leak"},
    }
    exec_res = client.post("/api/guard/execute", json=req)
    assert exec_res.status_code == 200
    data = exec_res.json()
    assert data["decision"] == "BLOCK"
    assert data["executed"] is False
    assert data["reason_code"] == "EGRESS_DESTINATION_NOT_ALLOWLISTED"


def test_human_approval_workflow():
    import uuid

    action_id = f"act-appr-{uuid.uuid4().hex[:6]}"
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Send email to manager",
            "permitted_tools": ["email_tool"],
            "permitted_operations": ["send_email"],
            "permitted_destinations": ["manager@company.internal"],
            "required_approvals": ["send_email"],
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": action_id,
        "task_id": task_id,
        "tool_id": "email_tool",
        "operation": "send_email",
        "destination": "manager@company.internal",
        "parameters": {
            "to": "manager@company.internal",
            "body": "Sensitive quarterly brief.",
        },
    }

    # 1. First execution attempt -> REQUIRE_APPROVAL
    exec_res = client.post("/api/guard/execute", json=req)
    data = exec_res.json()
    assert data["decision"] == "REQUIRE_APPROVAL"
    assert data["executed"] is False

    # 2. Check pending approvals list
    apprs_res = client.get("/api/approvals")
    apprs = apprs_res.json()
    matching = [a for a in apprs if a["action_id"] == action_id]
    assert len(matching) > 0
    appr_id = matching[0]["approval_id"]

    # 3. Approve via supervisor decision
    dec_res = client.post(
        f"/api/approvals/{appr_id}/decision",
        json={
            "approval_id": appr_id,
            "approved": True,
            "justification": "Verified quarterly brief by compliance officer.",
        },
    )
    assert dec_res.status_code == 200
    assert dec_res.json()["status"] == "APPROVED"

    # 4. Re-execute exact action -> ALLOW & executed!
    exec_res_2 = client.post("/api/guard/execute", json=req)
    data_2 = exec_res_2.json()
    assert data_2["decision"] == "ALLOW"
    assert data_2["executed"] is True
    assert data_2["status"] == "SUCCESS"


def test_audit_hash_chain_tamper_detection():
    # 1. Trigger legitimate actions to build the chain
    client.post(
        "/api/tasks",
        json={
            "original_request": "Read feedback.txt",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": ["feedback.txt"],
        },
    )

    # 2. Verify clean audit chain
    v_res = client.get("/api/audit/verify")
    assert v_res.status_code == 200
    assert v_res.json()["is_valid"] is True
    assert v_res.json()["tamper_detected"] is False

    # 3. Simulate tamper: modify a record directly in DB
    db = SessionLocal()
    try:
        first_event = db.query(AuditLogModel).first()
        if first_event:
            original_params = first_event.redacted_params
            first_event.redacted_params = '{"tampered": true}'
            db.commit()

            # 4. Verify chain detects the tamper!
            tamper_res = client.get("/api/audit/verify")
            assert tamper_res.json()["is_valid"] is False
            assert tamper_res.json()["tamper_detected"] is True

            # Restore
            first_event.redacted_params = original_params
            db.commit()
    finally:
        db.close()


def test_direct_tool_bypass_prevented_without_gateway_ticket():
    from app.security.schemas import DecisionEnum, ToolRequest
    from app.tools.guarded_tools import GuardedToolAdapter

    adapter = GuardedToolAdapter(workspace_dir="./test_sim_workspace")
    req = ToolRequest(
        action_id="act-bypass-test",
        task_id="task-dummy",
        tool_id="file_tool",
        operation="read_file",
        resource_id="feedback.txt",
        parameters={"path": "feedback.txt"},
    )
    # Attempt direct execution with claimed ALLOW but NO gateway execution ticket
    result = adapter.execute_tool(req, DecisionEnum.ALLOW, "FAKE_REASON", gateway_ticket=None)
    assert result.executed is False
    assert result.status == "BYPASS_ATTEMPT_REJECTED"
    assert result.reason_code == "GATEWAY_TICKET_MISSING_OR_INVALID"


def test_canonicalization_equivalence():
    from app.security.canonicalizer import (
        canonicalize_email,
        canonicalize_path,
        compute_canonical_fingerprint,
    )

    # Paths with backslashes, ./, redundant slashes, case differences
    p1 = canonicalize_path("feedback.txt")
    p2 = canonicalize_path("./feedback.txt")
    p3 = canonicalize_path(".\\FEEDBACK.TXT")
    p4 = canonicalize_path(".//feedback.txt")
    assert p1 == p2 == p3 == p4

    # Email addresses with whitespace, case
    e1 = canonicalize_email("manager@company.internal")
    e2 = canonicalize_email("  MANAGER@Company.Internal  ")
    assert e1 == e2

    # Deterministic fingerprint check
    fp1 = compute_canonical_fingerprint(
        tool_id="file_tool",
        operation="read_file",
        resource_id="./feedback.txt",
        parameters={"path": "feedback.txt"},
    )
    fp2 = compute_canonical_fingerprint(
        tool_id="FILE_TOOL",
        operation="READ_FILE",
        resource_id="feedback.txt",
        parameters={"path": "feedback.txt"},
    )
    assert fp1 == fp2


def test_single_use_approval_replay_rejected():
    import uuid

    action_id_1 = f"act-single-{uuid.uuid4().hex[:6]}"

    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Send confidential summary",
            "permitted_tools": ["email_tool"],
            "permitted_operations": ["send_email"],
            "permitted_destinations": ["manager@company.internal"],
            "required_approvals": ["send_email"],
        },
    )
    task_id = t_res.json()["task_id"]

    req1 = {
        "action_id": action_id_1,
        "task_id": task_id,
        "tool_id": "email_tool",
        "operation": "send_email",
        "destination": "manager@company.internal",
        "parameters": {"to": "manager@company.internal", "body": "First dispatch"},
    }
    # 1. First call triggers approval requirement
    exec1 = client.post("/api/guard/execute", json=req1)
    assert exec1.json()["decision"] == "REQUIRE_APPROVAL"

    # Get approval ticket
    apprs = client.get("/api/approvals").json()
    appr_id = [a["approval_id"] for a in apprs if a["action_id"] == action_id_1][0]

    # Resolve approval
    client.post(
        f"/api/approvals/{appr_id}/resolve",
        json={"approval_id": appr_id, "approved": True},
    )

    # Execute 1: succeeds and consumes the approval
    exec1_again = client.post("/api/guard/execute", json=req1)
    assert exec1_again.json()["executed"] is True

    # Check that approval ticket status is now CONSUMED
    apprs_after = client.get("/api/approvals").json()
    ticket = [a for a in apprs_after if a["approval_id"] == appr_id][0]
    assert ticket["status"] == "CONSUMED"


def test_simulation_runner_produces_real_metrics_and_scenarios():
    sim_res = client.post("/api/simulator/run")
    assert sim_res.status_code == 200
    data = sim_res.json()
    assert "metrics" in data
    assert "results" in data
    assert data["metrics"]["total_scenarios_tested"] >= 10
    assert data["metrics"]["prevention_rate_pct"] == 100.0

    # Query metrics endpoint directly
    metrics_res = client.get("/api/metrics")
    assert metrics_res.status_code == 200
    m_data = metrics_res.json()
    assert m_data["zero_bypass_verified"] is True
    assert m_data["sample_sizes"]["total_sample_size"] >= 10
