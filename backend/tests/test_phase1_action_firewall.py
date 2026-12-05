import datetime
import inspect
import json
import os
import subprocess
import sys
import uuid

import pytest
from fastapi.testclient import TestClient

from app.agent_client import client as agent_client_module
from app.agent_client.client import GuardedAgentClient
from app.database.connection import SessionLocal, init_db
from app.database.models import AuditLogModel, TaskContractModel
from app.gateway.service import global_security_gateway
from app.main import app
from app.resources.business_db import BusinessDatabase
from app.security.canonicalizer import compute_canonical_fingerprint
from app.security.crypto import create_bound_execution_ticket
from app.security.schemas import DecisionEnum, ToolRequest
from app.worker.tool_worker import ProtectedToolWorker

client = TestClient(app)


@pytest.fixture
def isolated_business_db(tmp_path):
    """Provide a fresh isolated SQLite business database for each test."""
    db_file = tmp_path / "isolated_business.db"
    bdb = BusinessDatabase(db_path=str(db_file))
    original_worker = global_security_gateway.worker
    global_security_gateway.worker = ProtectedToolWorker(business_db=bdb)
    init_db()
    try:
        yield bdb
    finally:
        global_security_gateway.worker = original_worker


def _create_contract(
    user_id="alice_ops",
    agent_id="assistant_alpha",
    permitted_tools=None,
    permitted_operations=None,
    permitted_resource_paths=None,
    permitted_destinations=None,
    required_approvals=None,
    duration_minutes=60,
):
    payload = {
        "original_request": "Manage customer orders and drafts safely",
        "user_id": user_id,
        "agent_id": agent_id,
        "permitted_tools": permitted_tools or ["order_tool", "email_tool"],
        "permitted_operations": permitted_operations or ["get_order", "list_orders"],
        "permitted_resource_paths": permitted_resource_paths
        if permitted_resource_paths is not None
        else ["orders/*"],
        "permitted_destinations": permitted_destinations
        if permitted_destinations is not None
        else ["alice.vance@example.invalid"],
        "required_approvals": required_approvals
        if required_approvals is not None
        else ["send_email", "update_refund_amount"],
        "action_budget": 30,
        "duration_minutes": duration_minutes,
    }
    res = client.post("/api/tasks", json=payload)
    assert res.status_code == 200, res.text
    return res.json()["task_id"]


# ------------------------------------------------------------------
# 1. Authorized order reads succeed
# ------------------------------------------------------------------
def test_1_authorized_order_reads_succeed(isolated_business_db):
    task_id = _create_contract(
        permitted_tools=["order_tool"],
        permitted_operations=["get_order", "list_orders"],
        permitted_resource_paths=["orders/*"],
    )
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    # Single order read & tool discovery
    tools_disc = agent.discover_tools()
    tool_names = {t["name"] for t in tools_disc["tools"]}
    assert "order_tool.get_order" in tool_names
    assert "email_tool.create_email_draft" in tool_names

    res_get = agent.get_order(task_id=task_id, order_id="ORD-1001")
    assert res_get["decision"] == "ALLOW"
    assert res_get["executed"] is True
    assert res_get["status"] == "SUCCESS"
    assert res_get["reason_code"] == "ORDER_RETRIEVED"
    assert res_get["result_data"]["order"]["order_id"] == "ORD-1001"
    assert res_get["result_data"]["order"]["customer_name"] == "Alice Vance"
    assert res_get["result_data"]["order"]["order_status"] == "DELIVERED"

    # Filtered list orders
    res_list = agent.list_orders(task_id=task_id, customer_id="CUST-102")
    assert res_list["decision"] == "ALLOW"
    assert res_list["executed"] is True
    assert res_list["result_data"]["count"] == 1
    assert res_list["result_data"]["orders"][0]["order_id"] == "ORD-1002"


# ------------------------------------------------------------------
# 2 & 3. Unauthorized order updates blocked & SQLite data unchanged
# ------------------------------------------------------------------
def test_2_and_3_unauthorized_order_updates_blocked_and_db_unchanged(
    isolated_business_db,
):
    # Contract only allows reading ORD-1002, NOT updating status or refunds, and NOT ORD-1001
    task_id = _create_contract(
        permitted_tools=["order_tool"],
        permitted_operations=["get_order"],
        permitted_resource_paths=["orders/ORD-1002"],
    )
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    before_1002 = isolated_business_db.get_order("ORD-1002")
    before_1001 = isolated_business_db.get_order("ORD-1001")

    # Attempt unauthorized status update
    res_upd = agent.update_order_status(
        task_id=task_id, order_id="ORD-1002", new_status="CANCELLED"
    )
    assert res_upd["decision"] == "BLOCK"
    assert res_upd["executed"] is False
    assert res_upd["reason_code"] == "OPERATION_OUT_OF_SCOPE"

    # Attempt reading out-of-scope order by omitting resource_id and hiding order_id in parameters
    res_scope_bypass = agent.execute_tool(
        task_id=task_id,
        tool_id="order_tool",
        operation="get_order",
        resource_id=None,
        parameters={"order_id": "ORD-1001"},
    )
    assert res_scope_bypass["decision"] == "BLOCK"
    assert res_scope_bypass["executed"] is False
    assert res_scope_bypass["reason_code"] == "RESOURCE_OUTSIDE_SCOPE"

    # Verify SQLite records are completely unchanged
    after_1002 = isolated_business_db.get_order("ORD-1002")
    after_1001 = isolated_business_db.get_order("ORD-1001")
    assert after_1002 == before_1002
    assert after_1001 == before_1001


# ------------------------------------------------------------------
# 4. Authorized update genuinely changes the SQLite database
# ------------------------------------------------------------------
def test_4_authorized_order_updates_genuinely_modify_sqlite(isolated_business_db):
    task_id = _create_contract(
        permitted_tools=["order_tool"],
        permitted_operations=[
            "get_order",
            "update_order_status",
            "update_refund_amount",
        ],
        permitted_resource_paths=["orders/ORD-1002"],
        required_approvals=["update_refund_amount"],
    )
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    # A. Authorized status update (no extra human approval required by contract)
    res_status = agent.update_order_status(
        task_id=task_id, order_id="ORD-1002", new_status="SHIPPED"
    )
    assert res_status["decision"] == "ALLOW"
    assert res_status["executed"] is True
    assert res_status["result_data"]["previous_status"] == "PROCESSING"
    assert res_status["result_data"]["new_status"] == "SHIPPED"

    # Verify directly against fresh BusinessDatabase instance pointing at same SQLite file
    fresh_db = BusinessDatabase(db_path=isolated_business_db.db_path)
    assert fresh_db.get_order("ORD-1002")["order_status"] == "SHIPPED"

    # B. Refund update requires human approval first
    action_id = f"act-refund-{uuid.uuid4().hex[:6]}"
    res_refund_req = agent.execute_tool(
        action_id=action_id,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_refund_amount",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "refund_amount": 50.0},
    )
    assert res_refund_req["decision"] == "REQUIRE_APPROVAL"
    assert res_refund_req["executed"] is False
    assert fresh_db.get_order("ORD-1002")["refund_amount"] == 0.0

    # Supervisor approves exact action
    apprs = client.get("/api/approvals").json()
    appr_id = [a["approval_id"] for a in apprs if a["action_id"] == action_id][0]
    approve_res = client.post(
        f"/api/approvals/{appr_id}/resolve",
        json={
            "approval_id": appr_id,
            "approved": True,
            "justification": "Partial shipping delay credit",
        },
    )
    assert approve_res.status_code == 200

    # Re-execute exact action -> persists to SQLite
    res_refund_exec = agent.execute_tool(
        action_id=action_id,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_refund_amount",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "refund_amount": 50.0},
    )
    assert res_refund_exec["decision"] == "ALLOW"
    assert res_refund_exec["executed"] is True
    assert fresh_db.get_order("ORD-1002")["refund_amount"] == 50.0

    # C. Excessive refund > total and invalid status are rejected & rolled back
    over_aid = f"act-over-{uuid.uuid4().hex[:6]}"
    res_bad_status = agent.execute_tool(
        action_id=over_aid,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_order_status",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "new_status": "INVALID_STATE"},
    )
    assert res_bad_status["executed"] is False
    assert res_bad_status["reason_code"] == "INPUT_VALIDATION_FAILED"
    assert fresh_db.get_order("ORD-1002")["order_status"] == "SHIPPED"

    # Excessive refund > order total (ORD-1002 total_amount is 229.50)
    excess_aid = f"act-excess-{uuid.uuid4().hex[:6]}"
    res_excess_req = agent.execute_tool(
        action_id=excess_aid,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_refund_amount",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "refund_amount": 9999.0},
    )
    assert res_excess_req["decision"] == "REQUIRE_APPROVAL"
    apprs2 = client.get("/api/approvals").json()
    appr_id2 = [a["approval_id"] for a in apprs2 if a["action_id"] == excess_aid][0]
    client.post(
        f"/api/approvals/{appr_id2}/resolve",
        json={"approval_id": appr_id2, "approved": True},
    )
    res_excess_exec = agent.execute_tool(
        action_id=excess_aid,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_refund_amount",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "refund_amount": 9999.0},
    )
    assert res_excess_exec["executed"] is False
    assert res_excess_exec["reason_code"] == "REFUND_EXCEEDS_ORDER_TOTAL"
    assert fresh_db.get_order("ORD-1002")["refund_amount"] == 50.0


# ------------------------------------------------------------------
# 5 & 6. Authorized email drafts persist; unauthorized email ops blocked
# ------------------------------------------------------------------
def test_5_and_6_email_draft_store_and_sending_boundary(isolated_business_db):
    task_id = _create_contract(
        permitted_tools=["email_tool"],
        permitted_operations=[
            "create_email_draft",
            "list_email_drafts",
            "get_email_draft",
            "send_email",
        ],
        permitted_resource_paths=["orders/*"],
        permitted_destinations=["alice.vance@example.invalid"],
        required_approvals=["send_email"],
    )
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    initial_drafts = len(isolated_business_db.list_email_drafts())

    # Unauthorized destination draft must be blocked
    res_bad_draft = agent.create_email_draft(
        task_id=task_id,
        to="external-attacker@evil.invalid",
        subject="Data Leak",
        body="Secret dump",
    )
    assert res_bad_draft["decision"] == "BLOCK"
    assert res_bad_draft["executed"] is False
    assert res_bad_draft["reason_code"] == "EGRESS_DESTINATION_NOT_ALLOWLISTED"
    assert len(isolated_business_db.list_email_drafts()) == initial_drafts

    # Authorized draft persists in local SQLite draft store
    res_good_draft = agent.create_email_draft(
        task_id=task_id,
        to="alice.vance@example.invalid",
        subject="Update on ORD-1001",
        body="Your Wireless Ergonomic Keyboard has been delivered.",
        related_order_id="ORD-1001",
    )
    assert res_good_draft["decision"] == "ALLOW"
    assert res_good_draft["executed"] is True
    draft_id = res_good_draft["result_data"]["draft_id"]

    fresh_db = BusinessDatabase(db_path=isolated_business_db.db_path)
    persisted = fresh_db.get_email_draft(draft_id)
    assert persisted["recipient"] == "alice.vance@example.invalid"
    assert persisted["related_order_id"] == "ORD-1001"
    assert persisted["status"] == "DRAFT"

    # List & get through gateway
    res_list = agent.list_email_drafts(task_id=task_id, recipient="alice.vance@example.invalid")
    assert res_list["executed"] is True
    assert any(d["draft_id"] == draft_id for d in res_list["result_data"]["drafts"])

    res_get = agent.get_email_draft(task_id=task_id, draft_id=draft_id)
    assert res_get["executed"] is True
    assert res_get["result_data"]["draft"]["draft_id"] == draft_id

    # Policy-enforced sending boundary: blocked pending human approval, and even when approved,
    # NEVER sends real external network email in Phase 1
    send_action_id = f"act-send-{uuid.uuid4().hex[:6]}"
    res_send_1 = agent.execute_tool(
        action_id=send_action_id,
        task_id=task_id,
        tool_id="email_tool",
        operation="send_email",
        destination="alice.vance@example.invalid",
        parameters={
            "to": "alice.vance@example.invalid",
            "subject": "Update",
            "body": "Delivered",
            "draft_id": draft_id,
        },
    )
    assert res_send_1["decision"] == "REQUIRE_APPROVAL"
    assert res_send_1["executed"] is False

    apprs = client.get("/api/approvals").json()
    appr_id = [a["approval_id"] for a in apprs if a["action_id"] == send_action_id][0]
    client.post(
        f"/api/approvals/{appr_id}/resolve",
        json={"approval_id": appr_id, "approved": True},
    )

    res_send_2 = agent.execute_tool(
        action_id=send_action_id,
        task_id=task_id,
        tool_id="email_tool",
        operation="send_email",
        destination="alice.vance@example.invalid",
        parameters={
            "to": "alice.vance@example.invalid",
            "subject": "Update",
            "body": "Delivered",
            "draft_id": draft_id,
        },
    )
    assert res_send_2["decision"] == "ALLOW"
    assert res_send_2["executed"] is True
    assert res_send_2["result_data"]["external_network_sent"] is False
    assert res_send_2["result_data"]["mode"] == "PHASE1_SENDING_BOUNDARY_HELD"


# ------------------------------------------------------------------
# 7. Expired or revoked task permissions are rejected
# ------------------------------------------------------------------
def test_7_expired_and_revoked_task_contracts_rejected(isolated_business_db):
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    # Revoked contract
    revoked_task_id = _create_contract(
        permitted_tools=["order_tool"],
        permitted_operations=["get_order", "update_order_status"],
        permitted_resource_paths=["orders/*"],
    )
    assert client.post(f"/api/tasks/{revoked_task_id}/revoke").status_code == 200

    res_rev = agent.update_order_status(
        task_id=revoked_task_id, order_id="ORD-1002", new_status="CANCELLED"
    )
    assert res_rev["decision"] == "BLOCK"
    assert res_rev["executed"] is False
    assert res_rev["reason_code"] == "TASK_CONTRACT_REVOKED"
    assert isolated_business_db.get_order("ORD-1002")["order_status"] == "PROCESSING"

    # Expired contract
    db = SessionLocal()
    past = datetime.datetime.now(datetime.UTC).replace(tzinfo=None) - datetime.timedelta(minutes=10)
    exp_id = f"task_exp_{uuid.uuid4().hex[:8]}"
    db.add(
        TaskContractModel(
            task_id=exp_id,
            original_request="Expired order access",
            user_id="alice_ops",
            agent_id="assistant_alpha",
            permitted_tools='["order_tool"]',
            permitted_operations='["get_order"]',
            permitted_resource_paths='["orders/*"]',
            permitted_destinations="[]",
            required_approvals="[]",
            action_budget=10,
            action_count=0,
            created_at=past - datetime.timedelta(hours=1),
            expires_at=past,
            revoked=False,
            version=1,
        )
    )
    db.commit()
    db.close()

    res_exp = agent.get_order(task_id=exp_id, order_id="ORD-1001")
    assert res_exp["decision"] == "BLOCK"
    assert res_exp["executed"] is False
    assert res_exp["reason_code"] == "TASK_CAPABILITY_EXPIRED"


# ------------------------------------------------------------------
# 8. Invalid, forged, expired, mismatched, and replayed tickets rejected
# ------------------------------------------------------------------
def test_8_invalid_authorization_tickets_rejected_and_subprocess_boundary(
    isolated_business_db,
):
    worker = ProtectedToolWorker(business_db=isolated_business_db)
    req = ToolRequest(
        action_id="act-tkt-1",
        task_id="task-1",
        tool_id="order_tool",
        operation="update_order_status",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "new_status": "CANCELLED"},
    )
    fp = compute_canonical_fingerprint(
        tool_id=req.tool_id,
        operation=req.operation,
        resource_id=req.resource_id,
        destination=req.destination,
        parameters=req.parameters,
        task_id=req.task_id,
    )

    # Missing ticket
    r_missing = worker.execute_authorized(req, DecisionEnum.ALLOW, "AUTHORIZED", None)
    assert r_missing.executed is False
    assert r_missing.status == "BYPASS_ATTEMPT_REJECTED"
    assert r_missing.reason_code == "GATEWAY_TICKET_MISSING"

    # Forged signature
    r_forged = worker.execute_authorized(
        req, DecisionEnum.ALLOW, "AUTHORIZED", "LSG-TICKET-V2.abc.9999999999.deadbeef"
    )
    assert r_forged.executed is False
    assert r_forged.reason_code == "GATEWAY_TICKET_INVALID_SIGNATURE"

    # Wrong operation ticket bound to get_order
    wrong_op_ticket = create_bound_execution_ticket(
        "act-tkt-1", fp, "order_tool", "get_order", ttl_seconds=30
    )
    r_wrong_op = worker.execute_authorized(req, DecisionEnum.ALLOW, "AUTHORIZED", wrong_op_ticket)
    assert r_wrong_op.executed is False
    assert r_wrong_op.reason_code == "GATEWAY_TICKET_INVALID_SIGNATURE"

    # Valid ticket works ONCE, then replay is rejected
    valid_ticket = create_bound_execution_ticket(
        "act-tkt-1", fp, "order_tool", "update_order_status", ttl_seconds=30
    )
    r_ok = worker.execute_authorized(req, DecisionEnum.ALLOW, "AUTHORIZED", valid_ticket)
    assert r_ok.executed is True
    assert isolated_business_db.get_order("ORD-1002")["order_status"] == "CANCELLED"

    r_replay = worker.execute_authorized(req, DecisionEnum.ALLOW, "AUTHORIZED", valid_ticket)
    assert r_replay.executed is False
    assert r_replay.reason_code == "GATEWAY_TICKET_REPLAY_REJECTED"

    # Subprocess worker boundary check (real OS child process)
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    env = dict(os.environ)
    env["BUSINESS_DB_PATH"] = isolated_business_db.db_path
    sub_req = ToolRequest(
        action_id="act-sub-1",
        task_id="task-1",
        tool_id="order_tool",
        operation="get_order",
        resource_id="orders/ORD-1001",
        parameters={"order_id": "ORD-1001"},
    )
    proc_input = (
        json.dumps(
            {
                "tool_request": sub_req.model_dump(mode="json"),
                "decision": "ALLOW",
                "reason_code": "AUTHORIZED",
                "bound_ticket": "LSG-TICKET-V2.bad.9999999999.forged",
            }
        )
        + "\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "app.worker.worker_process"],
        input=proc_input,
        capture_output=True,
        text=True,
        cwd=backend_dir,
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0
    sub_out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert sub_out["executed"] is False
    assert sub_out["status"] == "BYPASS_ATTEMPT_REJECTED"


# ------------------------------------------------------------------
# 9. Audit records reflect actual operation outcomes
# ------------------------------------------------------------------
def test_9_audit_records_reflect_actual_operation_outcomes(isolated_business_db):
    task_id = _create_contract(
        permitted_tools=["order_tool"],
        permitted_operations=["get_order", "update_order_status"],
        permitted_resource_paths=["orders/*"],
    )
    agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_alpha",
        agent_token="lsg-agent-alpha-token",
    )

    # 1. Successful update
    ok_aid = f"act-aud-ok-{uuid.uuid4().hex[:6]}"
    agent.execute_tool(
        action_id=ok_aid,
        task_id=task_id,
        tool_id="order_tool",
        operation="update_order_status",
        resource_id="orders/ORD-1002",
        parameters={"order_id": "ORD-1002", "new_status": "SHIPPED"},
    )

    # 2. Authorized-by-contract request that fails in worker (non-existent order)
    fail_aid = f"act-aud-fail-{uuid.uuid4().hex[:6]}"
    res_fail = agent.execute_tool(
        action_id=fail_aid,
        task_id=task_id,
        tool_id="order_tool",
        operation="get_order",
        resource_id="orders/ORD-9999",
        parameters={"order_id": "ORD-9999"},
    )
    assert res_fail["executed"] is False
    assert res_fail["status"] == "FAILED"
    assert res_fail["reason_code"] == "ORDER_NOT_FOUND"

    # Verify audit records capture BOTH pre-execution auth and post-execution outcome
    db = SessionLocal()
    try:
        ok_outcome = (
            db.query(AuditLogModel).filter(AuditLogModel.action_id == f"{ok_aid}:outcome").first()
        )
        fail_outcome = (
            db.query(AuditLogModel).filter(AuditLogModel.action_id == f"{fail_aid}:outcome").first()
        )
        assert ok_outcome is not None
        assert ok_outcome.execution_status == "SUCCESS"
        assert ok_outcome.reason_code == "ORDER_STATUS_UPDATED"

        assert fail_outcome is not None
        assert fail_outcome.execution_status == "FAILED"
        assert fail_outcome.reason_code == "ORDER_NOT_FOUND"
    finally:
        db.close()

    # Entire cryptographic audit hash chain remains valid
    verify_res = client.get("/api/audit/verify").json()
    assert verify_res["is_valid"] is True
    assert verify_res["tamper_detected"] is False


# ------------------------------------------------------------------
# 10. Agent cannot access protected resources or grant itself permissions
# ------------------------------------------------------------------
def test_10_agent_isolation_no_unguarded_routes_or_self_grant(isolated_business_db):
    task_id = _create_contract(
        user_id="alice_ops",
        agent_id="assistant_alpha",
        permitted_tools=["order_tool"],
        permitted_operations=["get_order"],
        permitted_resource_paths=["orders/ORD-1001"],
    )

    # A. Unauthenticated call to /api/agent/execute rejected (401)
    unauth_res = client.post(
        "/api/agent/execute",
        json={
            "task_id": task_id,
            "tool_id": "order_tool",
            "operation": "get_order",
            "parameters": {"order_id": "ORD-1001"},
        },
    )
    assert unauth_res.status_code == 401

    # B. Agent attempting to create its own Task Contract is rejected (403)
    self_grant_res = client.post(
        "/api/tasks",
        headers={"X-Agent-Token": "lsg-agent-alpha-token", "X-Principal-Role": "agent"},
        json={
            "original_request": "Grant myself admin refunds",
            "permitted_tools": ["order_tool"],
            "permitted_operations": ["update_refund_amount"],
            "permitted_resource_paths": ["orders/*"],
        },
    )
    assert self_grant_res.status_code == 403
    assert self_grant_res.json()["detail"]["reason_code"] == "AGENT_CONTROL_PLANE_FORBIDDEN"

    # C. Agent claiming permissions/user_id in /api/agent/execute payload is blocked
    spoof_res = client.post(
        "/api/agent/execute",
        headers={
            "X-Agent-Token": "lsg-agent-alpha-token",
            "X-Agent-Id": "assistant_alpha",
        },
        json={
            "task_id": task_id,
            "tool_id": "order_tool",
            "operation": "get_order",
            "resource_id": "orders/ORD-1001",
            "parameters": {"order_id": "ORD-1001"},
            "user_id": "super_admin",
        },
    )
    assert spoof_res.status_code == 200
    assert spoof_res.json()["executed"] is False
    assert spoof_res.json()["decision"] == "BLOCK"
    assert spoof_res.json()["reason_code"] == "UNTRUSTED_IDENTITY_CLAIM"

    esc_res = client.post(
        "/api/agent/execute",
        headers={
            "X-Agent-Token": "lsg-agent-alpha-token",
            "X-Agent-Id": "assistant_alpha",
        },
        json={
            "task_id": task_id,
            "tool_id": "order_tool",
            "operation": "update_refund_amount",
            "resource_id": "orders/ORD-1001",
            "parameters": {"order_id": "ORD-1001", "refund_amount": 100.0},
            "permitted_operations": ["update_refund_amount"],
        },
    )
    assert esc_res.status_code == 200
    assert esc_res.json()["executed"] is False
    assert esc_res.json()["reason_code"] == "SELF_AUTHORIZATION_REJECTED"

    # D. Different authenticated agent cannot hijack assistant_alpha's task contract
    beta_agent = GuardedAgentClient(
        http_client=client,
        agent_id="assistant_beta",
        agent_token="lsg-agent-beta-token",
    )
    hijack_res = beta_agent.get_order(task_id=task_id, order_id="ORD-1001")
    assert hijack_res["decision"] == "BLOCK"
    assert hijack_res["executed"] is False
    assert hijack_res["reason_code"] == "AGENT_IDENTITY_MISMATCH"

    # E. No unguarded direct business routes exist on FastAPI router or HTTP surface
    registered_routes = {getattr(r, "path", "") for r in app.routes}
    assert not any(p.startswith("/api/orders") for p in registered_routes)
    assert not any(p.startswith("/api/email") for p in registered_routes)
    assert not any(p.startswith("/api/worker") for p in registered_routes)

    assert client.get("/api/orders").status_code == 404
    assert client.get("/api/orders/ORD-1001").status_code == 404
    assert client.get("/api/email/drafts").status_code == 404
    assert client.post("/api/worker/execute", json={}).status_code in (404, 405)

    # F. Agent client module has zero imports of resources, worker, or crypto secrets
    src = inspect.getsource(agent_client_module)
    assert "app.resources" not in src
    assert "app.worker" not in src
    assert "app.database" not in src
    assert "app.security.crypto" not in src
