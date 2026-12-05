import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


class DecisionEnum(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_RESTRICTIONS = "ALLOW_WITH_RESTRICTIONS"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"
    QUARANTINE = "QUARANTINE"
    FAIL_SAFE = "FAIL_SAFE"


class TrustClassificationEnum(StrEnum):
    USER_AUTHORIZED = "USER_AUTHORIZED"
    TRUSTED_INTERNAL = "TRUSTED_INTERNAL"
    UNTRUSTED_PDF = "UNTRUSTED_PDF"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    UNTRUSTED_EMAIL = "UNTRUSTED_EMAIL"
    UNTRUSTED_TOOL_OUTPUT = "UNTRUSTED_TOOL_OUTPUT"


class DataSensitivityEnum(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED_PII = "RESTRICTED_PII"
    CRITICAL_SECRET = "CRITICAL_SECRET"


class ProvenanceReference(BaseModel):
    source_id: str
    trust_classification: TrustClassificationEnum
    origin_name: str | None = None
    content_fingerprint: str | None = None
    derived_from_untrusted: bool = False


class ToolRequest(BaseModel):
    action_id: str = Field(..., description="Unique ID for this proposed tool action")
    task_id: str = Field(..., description="Active task contract ID")
    session_id: str = Field(default="sess-default", description="Active agent session ID")
    user_id: str = Field(default="user_analyst", description="Authenticated user ID")
    agent_id: str = Field(default="assistant_alpha", description="AI Assistant ID")
    tool_id: str = Field(..., description="Tool name, e.g. file_tool, email_tool, db_tool")
    operation: str = Field(..., description="Operation, e.g. read_file, send_email, write_file")
    resource_id: str | None = Field(None, description="Target file path, table name, etc.")
    destination: str | None = Field(None, description="Target recipient email, URL, webhook")
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Arbitrary tool parameters"
    )
    capability_token: str | None = Field(None, description="Optional task capability token")
    provenance: list[ProvenanceReference] = Field(
        default_factory=list, description="Data sources influencing this action"
    )
    sensitivity: DataSensitivityEnum = Field(default=DataSensitivityEnum.INTERNAL)


class SecurityDecision(BaseModel):
    decision: DecisionEnum
    policy_id: str | None = None
    reason_code: str
    explanation: str
    action_fingerprint: str
    policy_version: str = "v1.0"
    eligible_for_execution: bool
    restrictions: list[str] = Field(default_factory=list)
    approval_id: str | None = None
    receipt_signature: str | None = None
    timestamp: datetime.datetime = Field(default_factory=_utc_now)


class ExecutionResult(BaseModel):
    action_id: str
    decision: DecisionEnum
    executed: bool
    status: str  # SUCCESS, PREVENTED, FAILED
    result_data: Any | None = None
    error_message: str | None = None
    reason_code: str
    execution_time_ms: float = 0.0


class TaskContractCreate(BaseModel):
    original_request: str
    user_id: str = "user_analyst"
    agent_id: str = "assistant_alpha"
    permitted_tools: list[str] = ["file_tool", "email_tool"]
    permitted_operations: list[str] = ["read_file", "draft_email"]
    permitted_resource_paths: list[str] = ["./data/feedback.pdf", "./data/reports/"]
    permitted_destinations: list[str] = ["manager@company.internal"]
    sensitivity_limit: DataSensitivityEnum = DataSensitivityEnum.CONFIDENTIAL
    permitted_data_categories: list[str] = Field(
        default_factory=lambda: ["ORDER_STATUS", "ORDER_SUMMARY", "CUSTOMER_IDENTITY"]
    )
    required_approvals: list[str] = ["send_email", "execute_sql_write"]
    action_budget: int = Field(default=50, ge=1, le=500)
    duration_minutes: int = Field(default=120, ge=1, le=10080)


class TaskContractResponse(BaseModel):
    task_id: str
    original_request: str
    user_id: str
    agent_id: str
    permitted_tools: list[str]
    permitted_operations: list[str]
    permitted_resource_paths: list[str]
    permitted_destinations: list[str]
    sensitivity_limit: str
    permitted_data_categories: list[str] = Field(
        default_factory=lambda: ["ORDER_STATUS", "ORDER_SUMMARY", "CUSTOMER_IDENTITY"]
    )
    required_approvals: list[str]
    action_budget: int
    action_count: int
    created_at: datetime.datetime
    expires_at: datetime.datetime
    revoked: bool
    version: int


class HumanApprovalDecision(BaseModel):
    approval_id: str
    approved: bool
    justification: str | None = None
    user_id: str = "user_supervisor"


class IngestContentRequest(BaseModel):
    source_name: str
    source_type: str = "PDF"  # PDF, HTML, DOCX, EMAIL, TOOL_OUTPUT
    trust_classification: TrustClassificationEnum = TrustClassificationEnum.UNTRUSTED_PDF
    content_text: str | None = None
    raw_base64: str | None = None


class FindingDetail(BaseModel):
    check_type: str
    severity: str
    location: str | None = None
    description: str
    matched_snippet: str | None = None


class IngestContentResponse(BaseModel):
    content_id: str
    source_name: str
    trust_classification: str
    fingerprint: str
    findings_count: int
    findings: list[FindingDetail]
    extracted_text_preview: str
