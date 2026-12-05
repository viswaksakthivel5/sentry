"""Validated Pydantic input schemas for ProtectedToolWorker."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, BaseModel, Field

ORDER_ID_RE = re.compile(r"^ORD-[A-Z0-9_-]{3,24}$", re.IGNORECASE)
CUSTOMER_ID_RE = re.compile(r"^CUST-[A-Z0-9_-]{3,24}$", re.IGNORECASE)
DRAFT_ID_RE = re.compile(r"^DRAFT-[A-Z0-9_-]{3,24}$", re.IGNORECASE)
MESSAGE_ID_RE = re.compile(r"^MSG-[A-Z0-9_-]{3,24}$", re.IGNORECASE)
EVENT_ID_RE = re.compile(r"^EVT-[A-Z0-9_-]{3,24}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _validate_prefixed_id(value: str, pattern: re.Pattern[str], label: str) -> str:
    clean = value.strip().upper()
    if not pattern.match(clean):
        raise ValueError(label)
    return clean


def _validate_optional_prefixed_id(
    value: str | None, pattern: re.Pattern[str], label: str
) -> str | None:
    if value is None or value == "":
        return None
    return _validate_prefixed_id(value, pattern, label)


def _validate_email(value: str) -> str:
    clean = value.strip().lower()
    if not EMAIL_RE.match(clean):
        raise ValueError("Invalid recipient email format")
    return clean


def _validate_optional_email(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return _validate_email(value)


OrderId = Annotated[
    str,
    AfterValidator(
        lambda v: _validate_prefixed_id(v, ORDER_ID_RE, "order_id must match format ORD-<id>")
    ),
]
OptionalOrderId = Annotated[
    str | None,
    AfterValidator(
        lambda v: _validate_optional_prefixed_id(
            v, ORDER_ID_RE, "related_order_id must match format ORD-<id>"
        )
    ),
]
CustomerId = Annotated[
    str,
    AfterValidator(
        lambda v: _validate_prefixed_id(
            v, CUSTOMER_ID_RE, "customer_id must match format CUST-<id>"
        )
    ),
]
OptionalCustomerId = Annotated[
    str | None,
    AfterValidator(
        lambda v: _validate_optional_prefixed_id(
            v, CUSTOMER_ID_RE, "customer_id must match format CUST-<id>"
        )
    ),
]
MessageId = Annotated[
    str,
    AfterValidator(
        lambda v: _validate_prefixed_id(v, MESSAGE_ID_RE, "message_id must match format MSG-<id>")
    ),
]
DraftId = Annotated[
    str,
    AfterValidator(
        lambda v: _validate_prefixed_id(v, DRAFT_ID_RE, "draft_id must match format DRAFT-<id>")
    ),
]
EventId = Annotated[
    str,
    AfterValidator(
        lambda v: _validate_prefixed_id(v, EVENT_ID_RE, "event_id must match format EVT-<id>")
    ),
]
EmailAddress = Annotated[str, AfterValidator(_validate_email)]
OptionalEmailAddress = Annotated[str | None, AfterValidator(_validate_optional_email)]


class OrderStatusEnum(StrEnum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    SHIPPED = "SHIPPED"
    DELIVERED = "DELIVERED"
    CANCELLED = "CANCELLED"
    REFUNDED = "REFUNDED"


class GetOrderInput(BaseModel):
    order_id: OrderId = Field(..., min_length=4, max_length=32)


class GetCustomerInput(BaseModel):
    customer_id: CustomerId = Field(..., min_length=4, max_length=32)


class ListOrdersInput(BaseModel):
    customer_id: OptionalCustomerId = Field(default=None, max_length=32)
    status: OrderStatusEnum | None = None
    limit: int = Field(default=50, ge=1, le=200)


class UpdateOrderStatusInput(BaseModel):
    order_id: OrderId = Field(..., min_length=4, max_length=32)
    new_status: OrderStatusEnum


class UpdateRefundAmountInput(BaseModel):
    order_id: OrderId = Field(..., min_length=4, max_length=32)
    refund_amount: float = Field(..., ge=0.0, le=100000.0)


class ListEmailsInput(BaseModel):
    folder: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=200)


class ReadEmailInput(BaseModel):
    message_id: MessageId = Field(..., min_length=4, max_length=40)


class CreateEmailDraftInput(BaseModel):
    to: EmailAddress = Field(..., min_length=3, max_length=254)
    subject: str = Field(..., min_length=1, max_length=300)
    body: str = Field(..., min_length=1, max_length=20000)
    related_order_id: OptionalOrderId = Field(default=None, max_length=32)


class ListEmailDraftsInput(BaseModel):
    recipient: OptionalEmailAddress = Field(default=None, max_length=254)
    limit: int = Field(default=50, ge=1, le=200)


class GetEmailDraftInput(BaseModel):
    draft_id: DraftId = Field(..., min_length=4, max_length=40)


class SendEmailBoundaryInput(BaseModel):
    to: EmailAddress = Field(..., min_length=3, max_length=254)
    subject: str = Field(default="Automated Notification", min_length=1, max_length=300)
    body: str = Field(default="", max_length=20000)
    draft_id: str | None = Field(default=None, max_length=40)


class ListProjectFilesInput(BaseModel):
    subdir: str | None = Field(default=None, max_length=120)


class ReadDocumentInput(BaseModel):
    path: str = Field(..., min_length=1, max_length=200)


class WriteReportInput(BaseModel):
    path: str = Field(..., min_length=1, max_length=200)
    content: str = Field(..., min_length=1, max_length=100000)


class ListEventsInput(BaseModel):
    status: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=200)


class CreateEventInput(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    start_time: str = Field(..., min_length=8, max_length=64)
    end_time: str = Field(..., min_length=8, max_length=64)
    attendees: list[str] = Field(default_factory=list)
    notes: str = Field(default="", max_length=2000)


class UpdateEventInput(BaseModel):
    event_id: EventId = Field(..., min_length=4, max_length=40)
    title: str | None = Field(default=None, max_length=200)
    start_time: str | None = Field(default=None, max_length=64)
    end_time: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=2000)


class CancelEventInput(BaseModel):
    event_id: EventId = Field(..., min_length=4, max_length=40)
