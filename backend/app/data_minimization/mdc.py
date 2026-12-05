import re
from copy import deepcopy
from typing import Any

from app.security.dlp_classifier import DLPClassifier, validate_luhn, validate_verhoeff

# Optional Microsoft Presidio evaluation (graceful fallback to deterministic DLP if absent)
try:
    import presidio_analyzer as _presidio_analyzer  # noqa: F401

    _PRESIDIO_AVAILABLE = True
except Exception:
    _PRESIDIO_AVAILABLE = False


CONFIDENTIALITY_RANK = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}

CATEGORY_TO_CLASSIFICATION: dict[str, str] = {
    "ORDER_STATUS": "INTERNAL",
    "ORDER_SUMMARY": "INTERNAL",
    "CUSTOMER_IDENTITY": "INTERNAL",
    "CUSTOMER_CONTACT": "CONFIDENTIAL",
    "FINANCIAL_DETAILS": "RESTRICTED",
    "INTERNAL_NOTES": "RESTRICTED",
}

ORDER_FIELD_CATEGORIES: dict[str, str] = {
    "order_id": "ORDER_STATUS",
    "customer_id": "ORDER_STATUS",
    "item_summary": "ORDER_SUMMARY",
    "order_status": "ORDER_STATUS",
    "delivery_status": "ORDER_STATUS",
    "currency": "ORDER_SUMMARY",
    "updated_at": "ORDER_STATUS",
    "customer_name": "CUSTOMER_IDENTITY",
    "customer_tier": "CUSTOMER_IDENTITY",
    "customer_email": "CUSTOMER_CONTACT",
    "customer_phone": "CUSTOMER_CONTACT",
    "billing_address": "CUSTOMER_CONTACT",
    "total_amount": "FINANCIAL_DETAILS",
    "refund_amount": "FINANCIAL_DETAILS",
    "payment_last4": "FINANCIAL_DETAILS",
    "customer_internal_notes": "INTERNAL_NOTES",
    "internal_order_notes": "INTERNAL_NOTES",
}

CUSTOMER_FIELD_CATEGORIES: dict[str, str] = {
    "customer_id": "CUSTOMER_IDENTITY",
    "full_name": "CUSTOMER_IDENTITY",
    "tier": "CUSTOMER_IDENTITY",
    "email": "CUSTOMER_CONTACT",
    "phone": "CUSTOMER_CONTACT",
    "billing_address": "CUSTOMER_CONTACT",
    "payment_last4": "FINANCIAL_DETAILS",
    "internal_notes": "INTERNAL_NOTES",
    "created_at": "CUSTOMER_IDENTITY",
}

EMAIL_FIELD_CATEGORIES: dict[str, str] = {
    "message_id": "ORDER_STATUS",
    "folder": "ORDER_STATUS",
    "sender": "CUSTOMER_CONTACT",
    "recipient": "CUSTOMER_CONTACT",
    "subject": "ORDER_SUMMARY",
    "body": "ORDER_SUMMARY",
    "related_order_id": "ORDER_STATUS",
    "created_at": "ORDER_STATUS",
}

_PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
_AADHAAR_RE = re.compile(r"\b(\d{4}[ -]?\d{4}[ -]?\d{4})\b")
_SECRET_RE = re.compile(
    r"(?i)\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,})\b"
)
_PARTIAL_SENSITIVE_TAIL_RE = re.compile(
    r"(?i)(?:sk[-_A-Za-z0-9]*|ghp_?[A-Za-z0-9]*|AIza[0-9A-Za-z\-_]*|AKIA[0-9A-Z]*|Bearer\s*[A-Za-z0-9._\-]*|\+?\d[\d\s\-\.\(\)]{1,24})$"
)


class MinimumDisclosureCompiler:
    """
    Intent-Aware Minimum Disclosure Compiler (MDC).
    Deterministically selects and redacts structured fields and unstructured sensitive
    entities according to confidentiality labels (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED)
    and Task Contract permitted_data_categories BEFORE data reaches the AI model.
    """

    @classmethod
    def sanitize_text_entities(
        cls, text: str, allowed_categories: set[str]
    ) -> tuple[str, list[str]]:
        if not text:
            return text, []
        withheld_tags: list[str] = [f"text:{det['type']}" for det in DLPClassifier.scan_text(text)]
        cleaned = _SECRET_RE.sub("[REDACTED_SECRET]", text)
        for p_name in (
            "OPENAI_API_KEY",
            "AWS_ACCESS_KEY",
            "GENERIC_SECRET_KEY",
            "MD_IMAGE_EXFIL",
            "PAN_CARD",
            "IFSC_CODE",
            "UPI_ID",
        ):
            if pat := DLPClassifier.PATTERNS.get(p_name):
                tag_lbl = (
                    "[REDACTED_SECRET]"
                    if "KEY" in p_name or "EXFIL" in p_name
                    else "[REDACTED_PII]"
                )
                cleaned = pat.sub(tag_lbl, cleaned)

        cleaned, has_card = cls._scrub_validated_pattern(
            cleaned, _CARD_RE, validate_luhn, "[REDACTED_CARD]"
        )
        cleaned, has_aadhaar = cls._scrub_validated_pattern(
            cleaned, _AADHAAR_RE, validate_verhoeff, "[REDACTED_AADHAAR]"
        )
        if "[REDACTED_SECRET]" in cleaned:
            withheld_tags.append("text:secret_or_token")
        if has_card:
            withheld_tags.append("text:PAYMENT_CARD")
        if has_aadhaar:
            withheld_tags.append("text:AADHAAR_NUMBER")

        if (
            "ALL" not in allowed_categories
            and "CUSTOMER_CONTACT" not in allowed_categories
            and _PHONE_RE.search(cleaned)
        ):
            cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
            withheld_tags.append("text:phone_number")

        return cleaned, sorted(set(withheld_tags))

    @staticmethod
    def _scrub_validated_pattern(
        text: str,
        pattern: re.Pattern[str],
        validator: Any,
        replacement: str,
    ) -> tuple[str, bool]:
        redacted = False

        def _repl(match: re.Match[str]) -> str:
            nonlocal redacted
            digits = re.sub(r"\D", "", match.group(0))
            if validator(digits):
                redacted = True
                return replacement
            return match.group(0)

        return pattern.sub(_repl, text), redacted

    @classmethod
    def sanitize_for_log(cls, payload: Any) -> Any:
        """Prevents leaked secrets or confidential fields in exception/log serialization."""
        if isinstance(payload, str):
            text, _ = cls.sanitize_text_entities(payload, {"ORDER_STATUS"})
            return text
        if isinstance(payload, dict):
            safe: dict[str, Any] = {}
            for k, v in payload.items():
                if k.lower() in {
                    "payment_last4",
                    "internal_notes",
                    "internal_order_notes",
                    "customer_internal_notes",
                    "billing_address",
                }:
                    safe[k] = "[REDACTED]"
                else:
                    safe[k] = cls.sanitize_for_log(v)
            return safe
        if isinstance(payload, list):
            return [cls.sanitize_for_log(x) for x in payload]
        return payload

    @classmethod
    def _filter_record(
        cls,
        record: dict[str, Any],
        field_map: dict[str, str],
        allowed_categories: set[str],
    ) -> tuple[dict[str, Any], list[str], list[str], dict[str, str]]:
        if "ALL" in allowed_categories:
            labels = {
                k: CATEGORY_TO_CLASSIFICATION.get(field_map.get(k, ""), "INTERNAL") for k in record
            }
            return deepcopy(record), list(record.keys()), [], labels

        filtered: dict[str, Any] = {}
        allowed_fields: list[str] = []
        withheld_fields: list[str] = []
        withheld_classifications: dict[str, str] = {}

        for key, val in record.items():
            category = field_map.get(key)
            if category is None or category in allowed_categories:
                if isinstance(val, str):
                    safe_val, tags = cls.sanitize_text_entities(val, allowed_categories)
                    filtered[key] = safe_val
                    for t in tags:
                        withheld_fields.append(t)
                        withheld_classifications[t] = "RESTRICTED"
                else:
                    filtered[key] = val
                allowed_fields.append(key)
            else:
                withheld_fields.append(key)
                withheld_classifications[key] = CATEGORY_TO_CLASSIFICATION.get(
                    category, "CONFIDENTIAL"
                )

        return filtered, allowed_fields, withheld_fields, withheld_classifications

    @classmethod
    def _apply_field_filter_to_key(
        cls,
        out: dict[str, Any],
        key: str,
        field_map: dict[str, str],
        allowed_cats: set[str],
        allowed_set: set[str],
        withheld_set: set[str],
        withheld_classes: dict[str, str],
        is_list: bool = False,
    ) -> None:
        val = out.get(key)
        if not is_list and isinstance(val, dict):
            f_rec, a_f, w_f, w_c = cls._filter_record(val, field_map, allowed_cats)
            out[key] = f_rec
            allowed_set.update(a_f)
            withheld_set.update(w_f)
            withheld_classes.update(w_c)
        elif is_list and isinstance(val, list):
            new_items = []
            for item in val:
                if isinstance(item, dict):
                    f_rec, a_f, w_f, w_c = cls._filter_record(item, field_map, allowed_cats)
                    new_items.append(f_rec)
                    allowed_set.update(a_f)
                    withheld_set.update(w_f)
                    withheld_classes.update(w_c)
            out[key] = new_items

    @classmethod
    def _max_classification(cls, allowed_cats: set[str]) -> str:
        if "ALL" in allowed_cats:
            return "RESTRICTED"
        max_class = "PUBLIC"
        max_rank = 0
        for cat in allowed_cats:
            cls_label = CATEGORY_TO_CLASSIFICATION.get(cat, "INTERNAL")
            rank = CONFIDENTIALITY_RANK.get(cls_label, 1)
            if rank > max_rank:
                max_rank = rank
                max_class = cls_label
        return max_class

    @classmethod
    def minimize_tool_result(
        cls,
        tool_id: str,
        operation: str,
        result_data: Any,
        permitted_data_categories: list[str],
    ) -> tuple[Any, dict[str, Any]]:
        if not isinstance(result_data, dict):
            return result_data, {
                "applied": False,
                "engine": "deterministic_policy+dlp_classifier",
                "presidio_available": _PRESIDIO_AVAILABLE,
                "max_disclosed_classification": "PUBLIC",
                "allowed_fields": [],
                "withheld_fields": [],
                "withheld_classifications": {},
                "redacted_count": 0,
                "permitted_categories": permitted_data_categories,
            }

        allowed_cats = {c.strip().upper() for c in (permitted_data_categories or ["ORDER_STATUS"])}
        op_lower = operation.strip().lower()
        out = deepcopy(result_data)
        withheld_set: set[str] = set()
        allowed_set: set[str] = set()
        withheld_classes: dict[str, str] = {}

        if tool_id == "order_tool":
            order_specs = {
                "get_order": ("order", ORDER_FIELD_CATEGORIES, False),
                "list_orders": ("orders", ORDER_FIELD_CATEGORIES, True),
                "get_customer": ("customer", CUSTOMER_FIELD_CATEGORIES, False),
            }
            if spec := order_specs.get(op_lower):
                cls._apply_field_filter_to_key(
                    out,
                    spec[0],
                    spec[1],
                    allowed_cats,
                    allowed_set,
                    withheld_set,
                    withheld_classes,
                    is_list=spec[2],
                )
        elif tool_id == "email_tool":
            for key, is_list in (
                ("email", False),
                ("draft", False),
                ("emails", True),
                ("drafts", True),
            ):
                if key in out:
                    cls._apply_field_filter_to_key(
                        out,
                        key,
                        EMAIL_FIELD_CATEGORIES,
                        allowed_cats,
                        allowed_set,
                        withheld_set,
                        withheld_classes,
                        is_list=is_list,
                    )
                    break
        elif tool_id == "file_tool" and isinstance(out.get("content"), str):
            safe_doc, doc_tags = cls.sanitize_text_entities(out["content"], allowed_cats)
            out["content"] = safe_doc
            withheld_set.update(doc_tags)
            for tag in doc_tags:
                withheld_classes[tag] = "RESTRICTED"

        max_class = cls._max_classification(allowed_cats)
        if withheld_set:
            out["_mdc_redacted_fields"] = sorted(withheld_set)

        total_seen = len(allowed_set) + len(withheld_set)
        privacy_reduction_pct = (
            round((len(withheld_set) / total_seen) * 100.0, 1) if total_seen > 0 else 0.0
        )

        report = {
            "applied": True,
            "engine": "deterministic_policy+dlp_classifier",
            "presidio_available": _PRESIDIO_AVAILABLE,
            "max_disclosed_classification": max_class,
            "allowed_fields": sorted(allowed_set),
            "withheld_fields": sorted(withheld_set),
            "withheld_classifications": withheld_classes,
            "redacted_count": len(withheld_set),
            "privacy_reduction_percent": privacy_reduction_pct,
            "permitted_categories": sorted(allowed_cats),
        }
        return out, report


class StreamingDLPRedactor:
    """
    Bounded-lookback token-stream redactor preserving MDC/DLP guarantees when
    secrets, cards, Aadhaar numbers, or restricted phones span chunk boundaries.
    Holds back only active candidate secret/digit/identifier tails across punctuation
    and space boundaries without premature regex matching until safe boundary or flush().
    """

    def __init__(self, allowed_categories: list[str] | None = None, max_holdback: int = 96):
        self.allowed_categories: set[str] = {
            c.strip().upper() for c in (allowed_categories or ["ORDER_STATUS"])
        }
        self.max_holdback = max_holdback
        self._buffer = ""
        self.redacted_tags: set[str] = set()

    def feed(self, delta: str) -> str:
        if not delta:
            return ""
        self._buffer += delta
        buf = self._buffer

        # Find earliest index that could participate in a trailing split secret/PII token
        # (either an active token run of [A-Za-z0-9_.\-/+=] or trailing digits/phone chars)
        split_idx = len(buf)
        if not buf[-1].isspace():
            # Hold back any trailing sensitive candidate or partial identifier token
            tail_m = _PARTIAL_SENSITIVE_TAIL_RE.search(buf)
            if tail_m and len(buf) - tail_m.start() <= self.max_holdback:
                split_idx = min(split_idx, tail_m.start())
            tok_m = re.search(r"[A-Za-z0-9_.\-/+=]{1,24}$", buf)
            if tok_m:
                split_idx = min(split_idx, tok_m.start())

        # Ensure bounded holdback even on pathological unbroken sequences without whitespace
        if len(buf) - split_idx > self.max_holdback:
            split_idx = len(buf) - self.max_holdback

        if split_idx <= 0:
            # Everything currently buffered may be a partial secret/token; await delimiter/flush.
            return ""

        safe_prefix = buf[:split_idx]
        self._buffer = buf[split_idx:]
        cleaned, tags = MinimumDisclosureCompiler.sanitize_text_entities(
            safe_prefix, self.allowed_categories
        )
        self.redacted_tags.update(tags)
        return cleaned

    def flush(self) -> str:
        if not self._buffer:
            return ""
        cleaned, tags = MinimumDisclosureCompiler.sanitize_text_entities(
            self._buffer, self.allowed_categories
        )
        self.redacted_tags.update(tags)
        self._buffer = ""
        return cleaned
