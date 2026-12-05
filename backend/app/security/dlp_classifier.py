import base64
import re
from typing import Any

# Verhoeff algorithm multiplication and permutation tables for Indian Aadhaar validation
VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def validate_verhoeff(num_str: str) -> bool:
    """Validate 12-digit Aadhaar number using Verhoeff checksum."""
    digits = [int(c) for c in num_str if c.isdigit()]
    if len(digits) != 12:
        return False
    c = 0
    reversed_digits = digits[::-1]
    for i, d in enumerate(reversed_digits):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]]
    return c == 0


def validate_luhn(card_str: str) -> bool:
    """Validate card number using Luhn algorithm."""
    digits = [int(c) for c in card_str if c.isdigit()]
    if len(digits) < 11 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = d * 2
            checksum += (doubled - 9) if doubled > 9 else doubled
        else:
            checksum += d
    return checksum % 10 == 0


class DLPClassifier:
    """
    Detects sensitive secrets, Indian PII, financial identifiers,
    and exfiltration encodings in parameters, text, and outbound payloads.
    """

    PATTERNS = {
        "OPENAI_API_KEY": re.compile(r"\bsk-[A-Za-z0-9_-]{20,64}\b"),
        "AWS_ACCESS_KEY": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "GENERIC_SECRET_KEY": re.compile(
            r'(?i)\b(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{16,64})["\']?'
        ),
        "PAN_CARD": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b"),
        "IFSC_CODE": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
        "UPI_ID": re.compile(
            r"\b[a-zA-Z0-9.\-_]{2,64}@(ok(?:axis|sbi|icici|hdfcbank)|paytm|upi|ybl|axl|ibl)\b",
            re.IGNORECASE,
        ),
        "MD_IMAGE_EXFIL": re.compile(
            r"!\[.*?\]\((https?://[^\s\)]+[\?&](?:data|secret|exfil|token)=.*?)\)",
            re.IGNORECASE,
        ),
    }

    @classmethod
    def _scan_base64_secrets(cls, text: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for b64_candidate in re.findall(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", text):
            try:
                decoded = base64.b64decode(b64_candidate).decode("utf-8", errors="ignore")
            except (ValueError, UnicodeDecodeError):
                continue
            if any(
                k in decoded.lower() for k in ("api_key", "sk-", "password", "secret", "token=")
            ):
                findings.append(
                    {
                        "type": "BASE64_ENCODED_SECRET",
                        "matched": f"b64({cls.redact_secret(decoded[:30])}...)",
                        "confidence": "HIGH",
                        "severity": "CRITICAL",
                    }
                )
        return findings

    @classmethod
    def scan_text(cls, text: str) -> list[dict[str, Any]]:
        if not text:
            return []
        findings: list[dict[str, Any]] = [
            {
                "type": name,
                "matched": cls.redact_secret(match.group(0)),
                "confidence": "HIGH",
                "severity": "CRITICAL" if "KEY" in name or "EXFIL" in name else "HIGH",
            }
            for name, pattern in cls.PATTERNS.items()
            for match in pattern.finditer(text)
        ]

        for am in re.findall(r"\b[2-9]{1}[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b", text):
            clean_digits = re.sub(r"[\s\-]", "", am)
            if validate_verhoeff(clean_digits):
                findings.append(
                    {
                        "type": "AADHAAR_NUMBER",
                        "matched": f"XXXXXXXX{clean_digits[-4:]}",
                        "confidence": "HIGH_VERHOEFF_VERIFIED",
                        "severity": "CRITICAL",
                    }
                )

        for cm in re.findall(r"\b(?:\d{4}[ -]?){3}\d{4}\b", text):
            clean_card = re.sub(r"[ -]", "", cm)
            if validate_luhn(clean_card):
                findings.append(
                    {
                        "type": "PAYMENT_CARD",
                        "matched": f"XXXX-XXXX-XXXX-{clean_card[-4:]}",
                        "confidence": "HIGH_LUHN_VERIFIED",
                        "severity": "CRITICAL",
                    }
                )

        findings.extend(cls._scan_base64_secrets(text))
        return findings

    @classmethod
    def redact_secret(cls, secret_str: str) -> str:
        """Safely redact secret values showing only prefix and suffix."""
        if len(secret_str) <= 6:
            return "***"
        return f"{secret_str[:3]}...{secret_str[-3:]}"
