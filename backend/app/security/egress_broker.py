"""Outbound network, webhook, and email egress enforcement."""

from __future__ import annotations

import ipaddress
import urllib.parse

from app.security.canonicalizer import canonicalize_destination
from app.security.schemas import DataSensitivityEnum, ToolRequest
from app.security.target_resolver import extract_destination

# Forbidden SSRF / Cloud Metadata Targets
BLOCKED_IP_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure link-local metadata
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
]

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "metadata.google.internal"})


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    for net in BLOCKED_IP_NETWORKS:
        if ip_obj in net:
            return str(net)
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    ):
        return ip_obj.compressed
    return None


def _check_ssrf(dest_clean: str) -> tuple[bool, str | None, str | None]:
    if not dest_clean.startswith(("http://", "https://")):
        return True, None, None
    try:
        parsed = urllib.parse.urlparse(dest_clean)
    except ValueError as exc:
        return False, "INVALID_DESTINATION_URI", f"Malformed destination URI: {exc}"

    hostname = (parsed.hostname or "").strip().lower()
    if hostname in _LOOPBACK_HOSTS:
        return (
            False,
            "SSRF_LOOPBACK_BLOCKED",
            f"Egress to loopback/local address '{hostname}' strictly prohibited.",
        )

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return True, None, None

    if blocked_range := _is_forbidden_ip(ip_obj):
        return (
            False,
            "SSRF_PRIVATE_METADATA_BLOCKED",
            f"Egress to private/cloud-metadata IP range '{blocked_range}' prohibited.",
        )
    return True, None, None


def _matches_allowlist(dest_canon: str, permitted_destinations: list[str]) -> bool:
    is_email = "@" in dest_canon and not dest_canon.startswith(("http://", "https://"))
    for allowed in permitted_destinations:
        norm_allowed = canonicalize_destination(allowed)
        if not norm_allowed:
            continue
        if norm_allowed.startswith("*@"):
            domain = norm_allowed[2:]
            if is_email and dest_canon.endswith((f"@{domain}", f".{domain}")):
                return True
        elif norm_allowed == dest_canon:
            return True
    return False


class EgressBroker:
    """
    Evaluates outbound network requests, emails, and webhooks for data exfiltration,
    SSRF vulnerabilities, unapproved recipient domains, and sensitive egress violations.
    """

    @classmethod
    def evaluate_egress(
        cls,
        req: ToolRequest,
        permitted_destinations: list[str],
    ) -> tuple[bool, str | None, str | None]:
        """Return ``(is_allowed, reason_code, explanation)``."""
        raw_dest, _ = extract_destination(req.destination, req.parameters or {})
        if not raw_dest:
            return True, None, None

        dest_canon = canonicalize_destination(raw_dest)
        ssrf_ok, ssrf_code, ssrf_msg = _check_ssrf(dest_canon)
        if not ssrf_ok:
            return False, ssrf_code, ssrf_msg

        if not _matches_allowlist(dest_canon, permitted_destinations):
            return (
                False,
                "EGRESS_DESTINATION_NOT_ALLOWLISTED",
                (
                    f"Destination '{raw_dest}' is not in the contract allowlist: "
                    f"{permitted_destinations}"
                ),
            )

        if req.sensitivity in (
            DataSensitivityEnum.RESTRICTED_PII,
            DataSensitivityEnum.CRITICAL_SECRET,
        ):
            return (
                False,
                "RESTRICTED_DATA_EGRESS_PROHIBITED",
                (
                    f"Transmission of {req.sensitivity.value} data to external "
                    "destination blocked by policy."
                ),
            )

        return True, None, None
