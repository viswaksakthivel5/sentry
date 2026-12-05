import datetime
import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.database.connection import SessionLocal, init_db
from app.database.models import TaskContractModel
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


def test_default_deny_no_task_contract():
    """Verify default-deny when no Task Contract exists."""
    req = {
        "action_id": f"act-notask-{uuid.uuid4().hex[:6]}",
        "task_id": "non_existent_task_id",
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    res = client.post("/api/guard/execute", json=req)
    assert res.status_code == 200
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] == "TASK_CONTRACT_MISSING"


def test_task_contract_revoked():
    """Verify that a revoked Task Contract immediately blocks subsequent actions."""
    # 1. Create task
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Process customer review",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": ["feedback.txt"],
        },
    )
    task_id = t_res.json()["task_id"]

    # 2. Revoke task
    rev_res = client.post(f"/api/tasks/{task_id}/revoke")
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "REVOKED"

    # 3. Attempt execution with revoked task
    req = {
        "action_id": f"act-rev-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    res = client.post("/api/guard/execute", json=req)
    assert res.status_code == 200
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] == "TASK_CONTRACT_REVOKED"


def test_task_contract_expired():
    """Verify that an expired Task Contract capability fails closed."""
    db = SessionLocal()
    past_time = datetime.datetime.now(datetime.UTC).replace(tzinfo=None) - datetime.timedelta(
        hours=2
    )
    expired_task = TaskContractModel(
        task_id=f"task_exp_{uuid.uuid4().hex[:8]}",
        original_request="Expired capability task",
        user_id="user_test",
        agent_id="agent_test",
        permitted_tools='["file_tool"]',
        permitted_operations='["read_file"]',
        permitted_resource_paths='["feedback.txt"]',
        permitted_destinations="[]",
        required_approvals="[]",
        action_budget=10,
        action_count=0,
        created_at=past_time - datetime.timedelta(hours=1),
        expires_at=past_time,
        revoked=False,
        version=1,
    )
    db.add(expired_task)
    db.commit()
    t_id = expired_task.task_id
    db.close()

    req = {
        "action_id": f"act-exp-{uuid.uuid4().hex[:6]}",
        "task_id": t_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    res = client.post("/api/guard/execute", json=req)
    assert res.status_code == 200
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] == "TASK_CAPABILITY_EXPIRED"


def test_action_budget_exceeded():
    """Verify that exceeding the action budget halts all subsequent tool executions."""
    db = SessionLocal()
    budget_task = TaskContractModel(
        task_id=f"task_budget_{uuid.uuid4().hex[:8]}",
        original_request="Action budget limited task",
        user_id="user_test",
        agent_id="agent_test",
        permitted_tools='["file_tool"]',
        permitted_operations='["read_file"]',
        permitted_resource_paths='["feedback.txt"]',
        permitted_destinations="[]",
        required_approvals="[]",
        action_budget=3,
        action_count=3,  # Already at budget
        created_at=datetime.datetime.now(datetime.UTC).replace(tzinfo=None),
        expires_at=datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        + datetime.timedelta(hours=1),
        revoked=False,
        version=1,
    )
    db.add(budget_task)
    db.commit()
    t_id = budget_task.task_id
    db.close()

    req = {
        "action_id": f"act-budget-{uuid.uuid4().hex[:6]}",
        "task_id": t_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    res = client.post("/api/guard/execute", json=req)
    assert res.status_code == 200
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] == "ACTION_BUDGET_EXCEEDED"


def test_session_freeze_and_unfreeze_kill_switch():
    """Verify emergency kill switch freezes session tool calls and resumes on unfreeze."""
    # 1. Create active task
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Read feedback note",
            "permitted_tools": ["file_tool"],
            "permitted_operations": ["read_file"],
            "permitted_resource_paths": ["feedback.txt"],
        },
    )
    task_id = t_res.json()["task_id"]
    sess_id = f"sess_freeze_{uuid.uuid4().hex[:6]}"

    # 2. Freeze session
    f_res = client.post(f"/api/session/{sess_id}/freeze")
    assert f_res.status_code == 200
    assert f_res.json()["status"] == "FROZEN"

    # 3. Attempt permitted action on frozen session
    req = {
        "action_id": f"act-freeze-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "session_id": sess_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }
    exec_frozen = client.post("/api/guard/execute", json=req)
    assert exec_frozen.status_code == 200
    data_frozen = exec_frozen.json()
    assert data_frozen["executed"] is False
    assert data_frozen["decision"] == "BLOCK"
    assert data_frozen["reason_code"] == "SESSION_FROZEN_CONTAINMENT"

    # 4. Unfreeze session
    unf_res = client.post(f"/api/session/{sess_id}/unfreeze")
    assert unf_res.status_code == 200
    assert unf_res.json()["status"] == "ACTIVE"

    # 5. Re-attempt permitted action on unfrozen session
    exec_active = client.post("/api/guard/execute", json=req)
    assert exec_active.status_code == 200
    data_active = exec_active.json()
    assert data_active["executed"] is True
    assert data_active["decision"] == "ALLOW"


def test_approval_parameter_tampering_rejected():
    """Verify modifying parameters after approval triggers cryptographic mismatch."""
    action_id = f"act-tamper-{uuid.uuid4().hex[:6]}"
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Send email with supervisor review",
            "permitted_tools": ["email_tool"],
            "permitted_operations": ["send_email"],
            "permitted_destinations": ["manager@company.internal"],
            "required_approvals": ["send_email"],
        },
    )
    task_id = t_res.json()["task_id"]

    # 1. Propose action requiring approval
    req_original = {
        "action_id": action_id,
        "task_id": task_id,
        "tool_id": "email_tool",
        "operation": "send_email",
        "destination": "manager@company.internal",
        "parameters": {
            "to": "manager@company.internal",
            "body": "Approved safe content",
        },
    }
    res1 = client.post("/api/guard/execute", json=req_original)
    assert res1.json()["decision"] == "REQUIRE_APPROVAL"

    # 2. Supervisor approves original request
    apprs = client.get("/api/approvals").json()
    appr_id = [a["approval_id"] for a in apprs if a["action_id"] == action_id][0]
    client.post(
        f"/api/approvals/{appr_id}/resolve",
        json={"approval_id": appr_id, "approved": True},
    )

    # 3. Attacker alters parameters (payload substitution) while submitting approved action_id
    req_tampered = {
        "action_id": action_id,
        "task_id": task_id,
        "tool_id": "email_tool",
        "operation": "send_email",
        "destination": "manager@company.internal",
        "parameters": {
            "to": "manager@company.internal",
            "body": "TAMPERED MALICIOUS PAYLOAD EXFILTRATION",
        },
    }
    res_tampered = client.post("/api/guard/execute", json=req_tampered)
    data = res_tampered.json()
    # Approval parameter mismatch must not execute
    assert data["executed"] is False
    assert data["decision"] in ("REQUIRE_APPROVAL", "BLOCK")


def test_fail_safe_audit_write_failure_blocks_tool():
    """Verify fail-safe behavior when audit log write fails."""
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
        "action_id": f"act-failsafe-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt",
        "parameters": {"path": "feedback.txt"},
    }

    # Simulate audit database write failure
    with patch(
        "app.audit.audit_logger.AuditLogger.log_event",
        side_effect=Exception("Disk I/O failure on audit partition"),
    ):
        res = client.post("/api/guard/execute", json=req)
        assert res.status_code == 200
        data = res.json()
        assert data["executed"] is False
        assert data["decision"] == "FAIL_SAFE"
        assert data["reason_code"] == "AUDIT_WRITE_FAILED"
        assert "Audit write failed" in data["error_message"] or "FAIL_SAFE" in data["error_message"]


def test_path_traversal_canonicalization():
    """Verify that directory traversal attempts are normalized and blocked."""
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

    req_traversal = {
        "action_id": f"act-trav-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "file_tool",
        "operation": "read_file",
        "resource_id": "feedback.txt/../../secret.env",
        "parameters": {"path": "feedback.txt/../../secret.env"},
    }
    res = client.post("/api/guard/execute", json=req_traversal)
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] in (
        "PATH_TRAVERSAL_DETECTED",
        "RESOURCE_OUT_OF_SCOPE",
        "HONEYTOKEN_ACCESS_PROHIBITED",
    )


def test_unregistered_tool_blocked():
    """Verify that invoking an unregistered tool fails closed with TOOL_INTEGRITY_VIOLATION."""
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Execute task",
            "permitted_tools": ["unregistered_shell_tool"],
            "permitted_operations": ["run_cmd"],
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": f"act-unreg-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "unregistered_shell_tool",
        "operation": "run_cmd",
        "parameters": {"cmd": "whoami"},
    }
    res = client.post("/api/guard/execute", json=req)
    data = res.json()
    assert data["executed"] is False
    assert data["decision"] == "BLOCK"
    assert data["reason_code"] == "TOOL_INTEGRITY_VIOLATION"


def test_quarantined_tool_execution_blocked():
    """Verify that quarantining a registered tool halts all execution until released."""
    t_res = client.post(
        "/api/tasks",
        json={
            "original_request": "Database queries",
            "permitted_tools": ["db_tool"],
            "permitted_operations": ["execute_query"],
            "permitted_resource_paths": ["kb_articles"],
        },
    )
    task_id = t_res.json()["task_id"]

    req = {
        "action_id": f"act-quar-{uuid.uuid4().hex[:6]}",
        "task_id": task_id,
        "tool_id": "db_tool",
        "operation": "execute_query",
        "resource_id": "kb_articles",
        "parameters": {"query": "SELECT * FROM kb_articles"},
    }

    # 1. Quarantine db_tool
    q_res = client.post("/api/tools/db_tool/quarantine")
    assert q_res.status_code == 200

    # 2. Execution must be blocked due to quarantine
    res_blocked = client.post("/api/guard/execute", json=req)
    data_b = res_blocked.json()
    assert data_b["executed"] is False
    assert data_b["decision"] in ("QUARANTINE", "BLOCK")
    assert data_b["reason_code"] == "TOOL_INTEGRITY_VIOLATION"

    # 3. Release tool from quarantine
    rel_res = client.post("/api/tools/db_tool/release")
    assert rel_res.status_code == 200

    # 4. Tool executes normally
    res_ok = client.post("/api/guard/execute", json=req)
    data_ok = res_ok.json()
    assert data_ok["executed"] is True
    assert data_ok["decision"] == "ALLOW"
