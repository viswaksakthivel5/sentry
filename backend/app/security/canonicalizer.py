import hashlib
import json
import logging
import os
import re
import unicodedata
import urllib.parse
from typing import Any

_logger = logging.getLogger(__name__)


def normalize_unicode(text: str) -> str:
    """Normalize Unicode using NFKC to defang homoglyph and zero-width normalization tricks."""
    if not isinstance(text, str):
        return text
    # Strip dangerous zero-width and format control characters
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]", "", text)
    return unicodedata.normalize("NFKC", text).strip()


def canonicalize_path(path: str) -> str:
    """Canonicalize a filesystem path to a clean, consistent relative or workspace path."""
    if not path:
        return ""
    norm = normalize_unicode(path).replace("\\", "/")
    # Remove redundant slashes
    norm = re.sub(r"/+", "/", norm)
    # Strip leading ./
    if norm.startswith("./"):
        norm = norm[2:]
    # Case-fold for consistent cross-platform matching
    return os.path.normpath(norm).replace("\\", "/").lower()


def canonicalize_email(email: str) -> str:
    """Canonicalize an email address: lowercase, strip spaces, normalize domain."""
    if not email:
        return ""
    clean = normalize_unicode(email).strip().lower()
    if "@" not in clean:
        return clean
    user, domain = clean.split("@", 1)
    # Strip subaddressing / plus-tags for strict identity check if appropriate, but keep core
    return f"{user}@{domain}"


def canonicalize_url(url: str) -> str:
    """Canonicalize a URL: lowercased scheme & host, strip default ports, normalize path."""
    if not url:
        return ""
    clean = normalize_unicode(url).strip()
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    # Strip default ports
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]

    path = parsed.path
    if not path or path == "/":
        path = ""
    else:
        path = re.sub(r"/+", "/", path)
        if path.endswith("/") and len(path) > 1:
            path = path[:-1]

    query = parsed.query
    if query:
        # Sort query params
        q_params = urllib.parse.parse_qsl(query)
        q_params.sort(key=lambda x: x[0])
        query = urllib.parse.urlencode(q_params)

    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def canonicalize_destination(dest: str) -> str:
    """Canonicalize email, URL, or webhook destination."""
    if not dest:
        return ""
    clean = normalize_unicode(dest).strip()
    if "@" in clean and not clean.startswith(("http://", "https://")):
        return canonicalize_email(clean)
    if clean.startswith(("http://", "https://")):
        return canonicalize_url(clean)
    return clean.lower()


def canonicalize_parameters(params: Any) -> Any:
    """Recursively canonicalize parameters dictionary or list."""
    if isinstance(params, dict):
        canon = {}
        for k in sorted(params.keys()):
            val = params[k]
            canon[str(k).lower().strip()] = canonicalize_parameters(val)
        return canon
    if isinstance(params, (list, tuple)):
        return [canonicalize_parameters(x) for x in params]
    if isinstance(params, str):
        return normalize_unicode(params)
    return params


def compute_canonical_fingerprint(
    tool_id: str,
    operation: str,
    resource_id: str | None = None,
    destination: str | None = None,
    parameters: dict[str, Any] | None = None,
    task_id: str | None = None,
) -> str:
    """
    Produce a deterministic SHA-256 fingerprint for a tool action.
    Ensures logically equivalent requests produce identical fingerprints.
    """
    canonical_payload = {
        "tool_id": normalize_unicode(tool_id).lower().strip(),
        "operation": normalize_unicode(operation).lower().strip(),
        "resource_id": canonicalize_path(resource_id) if resource_id else "",
        "destination": canonicalize_destination(destination) if destination else "",
        "parameters": canonicalize_parameters(parameters or {}),
        "task_id": normalize_unicode(task_id or "").strip(),
    }
    dumped = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def safe_json_loads(raw: str | None, default: Any) -> Any:
    """Safely deserialize JSON text, logging malformed payloads and returning default."""
    if not raw:
        return default() if callable(default) else default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        _logger.warning("Malformed JSON encountered in serialized field; using default")
        return default() if callable(default) else default
