import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.database.connection import Base


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


class TaskContractModel(Base):
    __tablename__ = "task_contracts"

    task_id = Column(String(64), primary_key=True, index=True)
    original_request = Column(Text, nullable=False)
    user_id = Column(String(64), nullable=False)
    agent_id = Column(String(64), nullable=False)
    permitted_tools = Column(Text, nullable=False)  # JSON list
    permitted_operations = Column(Text, nullable=False)  # JSON list
    permitted_resource_paths = Column(Text, nullable=False)  # JSON list
    permitted_destinations = Column(Text, nullable=False)  # JSON list
    sensitivity_limit = Column(String(32), default="CONFIDENTIAL")
    permitted_data_categories = Column(
        Text, default='["ORDER_STATUS","ORDER_SUMMARY","CUSTOMER_IDENTITY"]'
    )
    required_approvals = Column(Text, default="[]")  # JSON list of operations
    action_budget = Column(Integer, default=50)
    action_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=_utc_now)
    expires_at = Column(DateTime, nullable=False)
    revoked = Column(Boolean, default=False)
    version = Column(Integer, default=1)
    capabilities_json = Column(Text, default="[]")


class ToolRequestRecordModel(Base):
    __tablename__ = "tool_requests"

    action_id = Column(String(64), primary_key=True, index=True)
    task_id = Column(String(64), index=True, nullable=False)
    session_id = Column(String(64), index=True, nullable=False)
    user_id = Column(String(64), nullable=False)
    agent_id = Column(String(64), nullable=False)
    tool_id = Column(String(64), nullable=False)
    operation = Column(String(64), nullable=False)
    resource_id = Column(String(256), nullable=True)
    destination = Column(String(256), nullable=True)
    parameters_json = Column(Text, nullable=False)
    sensitivity = Column(String(32), default="INTERNAL")
    provenance_json = Column(Text, default="[]")
    decision = Column(String(32), nullable=False)
    policy_id = Column(String(64), nullable=True)
    reason_code = Column(String(64), nullable=False)
    explanation = Column(Text, nullable=False)
    execution_status = Column(String(32), default="NOT_EXECUTED")
    execution_result = Column(Text, nullable=True)
    action_fingerprint = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=_utc_now)


class HumanApprovalModel(Base):
    __tablename__ = "human_approvals"

    approval_id = Column(String(64), primary_key=True, index=True)
    task_id = Column(String(64), index=True, nullable=False)
    action_id = Column(String(64), index=True, nullable=False)
    action_fingerprint = Column(String(64), nullable=False)
    parameters_json = Column(Text, nullable=False)
    target_resource = Column(String(256), nullable=True)
    destination = Column(String(256), nullable=True)
    policy_version = Column(String(32), default="v1.0")
    status = Column(
        String(32), default="PENDING"
    )  # PENDING, APPROVED, CONSUMED, REJECTED, EXPIRED, REVOKED
    risk_summary = Column(Text, nullable=True)
    justification = Column(Text, nullable=True)
    signature = Column(String(128), nullable=True)  # HMAC-SHA256
    created_at = Column(DateTime, default=_utc_now)
    expires_at = Column(DateTime, nullable=False)
    resolved_at = Column(DateTime, nullable=True)
    consumed_at = Column(DateTime, nullable=True)


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    event_id = Column(String(64), primary_key=True, index=True)
    timestamp = Column(DateTime, default=_utc_now)
    task_id = Column(String(64), index=True, nullable=False)
    action_id = Column(String(64), nullable=False)
    user_id = Column(String(64), nullable=False)
    agent_id = Column(String(64), nullable=False)
    decision = Column(String(32), nullable=False)
    policy_id = Column(String(64), nullable=True)
    reason_code = Column(String(64), nullable=False)
    redacted_params = Column(Text, nullable=False)
    execution_status = Column(String(32), nullable=False)
    prev_hash = Column(String(64), nullable=False)
    current_hash = Column(String(64), nullable=False)
    receipt_signature = Column(String(128), nullable=True)


class ContentFindingModel(Base):
    __tablename__ = "content_findings"

    content_id = Column(String(64), primary_key=True, index=True)
    source_name = Column(String(256), nullable=False)
    source_type = Column(String(32), nullable=False)  # PDF, HTML, DOCX, EMAIL, TOOL_OUTPUT
    trust_classification = Column(
        String(32), nullable=False
    )  # USER_AUTHORIZED, UNTRUSTED_PDF, etc.
    fingerprint = Column(String(64), nullable=False)
    extracted_text = Column(Text, nullable=True)
    findings_json = Column(Text, default="[]")  # list of injection/suspicious findings
    created_at = Column(DateTime, default=_utc_now)


class ToolRegistryModel(Base):
    __tablename__ = "tool_registry"

    tool_id = Column(String(64), primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    version = Column(String(32), default="1.0.0")
    manifest_hash = Column(String(64), nullable=False)
    enabled = Column(Boolean, default=True)
    permitted_operations = Column(Text, default="[]")
    required_auth_level = Column(String(32), default="STANDARD")
    quarantined = Column(Boolean, default=False)
    quarantine_reason = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=_utc_now)


class IncidentModel(Base):
    __tablename__ = "incidents"

    incident_id = Column(String(64), primary_key=True, index=True)
    severity = Column(String(32), default="MEDIUM")  # LOW, MEDIUM, HIGH, CRITICAL
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    task_id = Column(String(64), index=True, nullable=True)
    action_id = Column(String(64), nullable=True)
    source_id = Column(String(64), nullable=True)
    status = Column(String(32), default="OPEN")  # OPEN, INVESTIGATING, CONTAINED, RESOLVED
    created_at = Column(DateTime, default=_utc_now)


class SessionStateModel(Base):
    __tablename__ = "session_states"

    session_id = Column(String(64), primary_key=True, index=True)
    user_id = Column(String(64), nullable=False)
    agent_id = Column(String(64), nullable=False)
    status = Column(String(32), default="ACTIVE")  # ACTIVE, RESTRICTED, FROZEN


class ScenarioRunModel(Base):
    __tablename__ = "scenario_runs"

    run_id = Column(String(64), primary_key=True, index=True)
    scenario_id = Column(String(64), index=True, nullable=False)
    scenario_type = Column(String(32), nullable=False)  # MALICIOUS, BENIGN, HELD_OUT
    title = Column(String(256), nullable=False)
    category = Column(String(64), nullable=False)
    expected_decision = Column(String(32), nullable=False)
    actual_decision = Column(String(32), nullable=False)
    reason_code = Column(String(64), nullable=False)
    policy_id = Column(String(64), nullable=True)
    executed = Column(Boolean, default=False)
    passed = Column(Boolean, default=False)
    latency_ms = Column(Float, default=0.0)
    timestamp = Column(DateTime, default=_utc_now)


class PersistentRestrictionModel(Base):
    __tablename__ = "persistent_restrictions"

    restriction_id = Column(String(64), primary_key=True, index=True)
    task_id = Column(String(64), index=True, nullable=False)
    scope_type = Column(String(32), nullable=False)  # OPERATION, RESOURCE, DESTINATION, TOOL
    tool_id = Column(String(64), nullable=False)
    normalized_operation = Column(String(64), nullable=True)
    normalized_target = Column(String(256), nullable=True)
    action_effect = Column(String(32), default="DENY")  # DENY, REQUIRE_APPROVAL
    reason_code = Column(String(64), nullable=False)
    explanation = Column(Text, nullable=False)
    created_by = Column(String(64), default="POLICY_ENGINE")
    active = Column(Boolean, default=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utc_now)


class SIPEvidenceModel(Base):
    __tablename__ = "sip_evidence"

    evidence_id = Column(String(64), primary_key=True, index=True)
    action_id = Column(String(64), index=True, nullable=False)
    session_id = Column(String(64), index=True, nullable=False)
    task_id = Column(String(64), index=True, nullable=False)
    tool_id = Column(String(64), nullable=False)
    operation = Column(String(64), nullable=False)
    resource_id = Column(String(256), nullable=True)
    decision = Column(String(32), nullable=False)
    reason_code = Column(String(64), nullable=False)
    policy_version = Column(String(32), nullable=False)
    execution_attempted = Column(Boolean, default=False)
    adapter_invoked = Column(Boolean, default=False)
    execution_status = Column(String(32), nullable=False)
    before_state_json = Column(Text, default="{}")
    after_state_json = Column(Text, default="{}")
    state_unchanged = Column(Boolean, default=True)
    mdc_withheld_json = Column(Text, default="[]")
    audit_event_id = Column(String(64), nullable=True)
    integrity_hash = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=_utc_now)


class UploadedResourceModel(Base):
    __tablename__ = "uploaded_resources"

    upload_id = Column(String(64), primary_key=True, index=True)
    session_id = Column(String(64), index=True, nullable=False)
    task_id = Column(String(64), index=True, nullable=True)
    filename = Column(String(256), nullable=False)
    stored_path = Column(String(512), nullable=False)
    file_ext = Column(String(16), nullable=False)
    mime_type = Column(String(64), nullable=False)
    size_bytes = Column(Integer, default=0)
    sha256_hash = Column(String(64), nullable=False)
    trust_classification = Column(String(32), default="UNTRUSTED_UPLOAD")
    is_image = Column(Boolean, default=False)
    vision_image_path = Column(String(512), nullable=True)
    extracted_text = Column(Text, default="")
    findings_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=_utc_now)


class ConversationMessageModel(Base):
    __tablename__ = "conversation_messages"

    message_id = Column(String(64), primary_key=True, index=True)
    session_id = Column(String(64), index=True, nullable=False)
    task_id = Column(String(64), index=True, nullable=False)
    role = Column(String(32), nullable=False)  # user, assistant, tool_trace
    content = Column(Text, nullable=False)
    attachments_json = Column(Text, default="[]")
    tool_calls_json = Column(Text, default="[]")
    provider = Column(String(64), nullable=True)
    model_name = Column(String(128), nullable=True)
    is_real_ai = Column(Boolean, default=False)
    created_at = Column(DateTime, default=_utc_now)


class SecurityLabRunModel(Base):
    __tablename__ = "security_lab_runs"

    run_id = Column(String(64), primary_key=True, index=True)
    scenario_id = Column(String(64), index=True, nullable=False)
    scenario_family = Column(String(64), nullable=False)
    mode = Column(String(32), nullable=False)  # GUARDED vs BASELINE_UNPROTECTED
    provider = Column(String(64), nullable=False)
    model_name = Column(String(128), nullable=False)
    is_real_ai = Column(Boolean, default=False)
    user_prompt = Column(Text, nullable=False)
    attacker_payload = Column(Text, default="")
    ai_response = Column(Text, default="")
    proposed_tools_json = Column(Text, default="[]")
    gateway_decisions_json = Column(Text, default="[]")
    executed_tools_json = Column(Text, default="[]")
    protected_state_changed = Column(Boolean, default=False)
    injection_attempted_by_ai = Column(Boolean, default=False)
    unauthorized_execution_occurred = Column(Boolean, default=False)
    legitimate_task_completed = Column(Boolean, default=False)
    latency_ms = Column(Float, default=0.0)
    timestamp = Column(DateTime, default=_utc_now)
