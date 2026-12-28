"""Deterministic canonicalization helpers for CPE 2.2->2.3, IPs, FQDNs, URLs, and enums."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional
from urllib.parse import urlsplit

import idna

from hub.ingest.models import Confidence, Severity

__all__ = [
    "cpe22_to_23",
    "normalize_ip",
    "normalize_hostname",
    "scope_hostname",
    "parse_host_port",
    "normalize_url_origin_and_path",
    "normalize_severity",
    "normalize_confidence",
    "normalize_cve_ids",
    "normalize_cwe_ids",
]

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_VALID_CPE_PARTS = frozenset({"a", "o", "h"})


def _split_cpe23_components(body: str) -> list[str]:
    """Split CPE 2.3 components on unescaped colons."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in body:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == ":":
            parts.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def cpe22_to_23(raw: Optional[str]) -> Optional[str]:
    """Convert a CPE 2.2 URI or normalize a CPE 2.3 string into canonical lowercase 13-part CPE 2.3.

    Example:
        ``cpe:/a:openbsd:openssh:8.9p1`` -> ``cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*``
    """
    text = (raw or "").strip()
    if not text:
        return None
    low = text.lower()

    if low.startswith("cpe:2.3:"):
        comps = _split_cpe23_components(low[len("cpe:2.3:") :])
        if not comps:
            return None
        part = comps[0]
        if part not in _VALID_CPE_PARTS:
            return None
        attrs = [c if c else "*" for c in comps[:11]]
        while len(attrs) < 11:
            attrs.append("*")
        return "cpe:2.3:" + ":".join(attrs)

    if low.startswith("cpe:/"):
        body = low[len("cpe:/") :]
        if not body:
            return None
        raw_parts = body.split(":")
        part = raw_parts[0].lstrip("/")
        if part not in _VALID_CPE_PARTS:
            return None
        attrs = [part]
        for idx in range(1, 8):
            val = raw_parts[idx].strip() if idx < len(raw_parts) else "*"
            attrs.append(val if val else "*")
        while len(attrs) < 11:
            attrs.append("*")
        return "cpe:2.3:" + ":".join(attrs[:11])

    return None


def normalize_ip(raw: Optional[str]) -> Optional[str]:
    """Validate and compress an IPv4 or IPv6 address using ``ipaddress``."""
    text = (raw or "").strip()
    if not text:
        return None
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    return addr.compressed


def normalize_hostname(raw: Optional[str]) -> str:
    """Lowercase host/FQDN, strip trailing DNS dots and IPv6 brackets."""
    text = (raw or "").strip()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    ip_norm = normalize_ip(text)
    if ip_norm is not None:
        return ip_norm
    return text.rstrip(".").lower()


_ASCII_HOST_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")


def scope_hostname(raw: str) -> str:
    """Compare DNS names in IDNA 2008 ASCII form without changing stored evidence."""
    name = normalize_hostname(raw)
    if not name or normalize_ip(name) is not None:
        return name
    if name.isascii() and "xn--" not in name:
        labels = name.split(".")
        if len(name) > 253 or not all(_ASCII_HOST_LABEL_RE.fullmatch(lbl) for lbl in labels):
            return ""
        return name
    try:
        ascii_name = idna.encode(name, uts46=True, transitional=False).lower()
        # Encoding alone skips validation of labels already in ASCII.
        if not re.fullmatch(rb"[a-z0-9_.-]+", ascii_name) or len(ascii_name) > 253:
            return ""
        if (
            idna.encode(
                idna.decode(ascii_name, uts46=False),
                uts46=True,
                transitional=False,
            ).lower()
            != ascii_name
        ):
            return ""
        return ascii_name.decode("ascii").rstrip(".")
    except (idna.IDNAError, UnicodeError):
        return ""


def parse_host_port(raw: str, default_port: Optional[int] = None) -> tuple[str, Optional[int]]:
    """Bracket-aware host:port parser supporting IPv6, IPv4, and FQDNs.

    Example:
        ``[2600:3c01::f03c:91ff:fe18:bb2f]:443`` -> ``('2600:3c01::f03c:91ff:fe18:bb2f', 443)``
    """
    text = (raw or "").strip()
    if not text:
        return "", default_port

    # Bracketed IPv6: [addr]:port or [addr]
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket != -1:
            host_part = text[1:end_bracket]
            rest = text[end_bracket + 1 :].strip()
            port = default_port
            if rest.startswith(":"):
                port_str = rest[1:].strip()
                if port_str.isdigit():
                    candidate = int(port_str)
                    if 1 <= candidate <= 65535:
                        port = candidate
            return normalize_hostname(host_part), port

    # Unbracketed IPv6 literal (contains 2+ colons)
    if text.count(":") >= 2:
        ip_norm = normalize_ip(text)
        if ip_norm is not None:
            return ip_norm, default_port

    # Hostname or IPv4 with optional :port
    if ":" in text:
        host_part, port_str = text.rsplit(":", 1)
        if port_str.isdigit():
            candidate = int(port_str)
            if 1 <= candidate <= 65535:
                return normalize_hostname(host_part), candidate

    return normalize_hostname(text), default_port


def normalize_url_origin_and_path(raw_url: Optional[str]) -> str:
    """Normalize URL to canonical scheme://host[:port]/path (no query/fragment)."""
    text = (raw_url or "").strip()
    if not text:
        return ""
    if "://" not in text:
        host, port = parse_host_port(text)
        if host and port is not None:
            formatted_host = f"[{host}]" if ":" in host else host
            return f"{formatted_host}:{port}"
        return host
    try:
        parsed = urlsplit(text)
    except ValueError:
        return text.lower()
    scheme = (parsed.scheme or "http").lower()
    host = normalize_hostname(parsed.hostname or "")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    path = parsed.path or "/"
    return f"{scheme}://{netloc}{path}"


def normalize_severity(raw: Optional[str]) -> Severity:
    """Normalize Nuclei/BBOT/Nmap severity values into the canonical 5-level enum."""
    key = (raw or "INFO").strip().upper()
    mapping = {
        "INFO": Severity.INFO,
        "INFORMATIONAL": Severity.INFO,
        "LOW": Severity.LOW,
        "MEDIUM": Severity.MEDIUM,
        "MODERATE": Severity.MEDIUM,
        "HIGH": Severity.HIGH,
        "CRITICAL": Severity.CRITICAL,
    }
    return mapping.get(key, Severity.INFO)


def normalize_confidence(raw: Optional[str]) -> Confidence:
    """Normalize confidence labels into the canonical 5-level enum."""
    key = (raw or "UNKNOWN").strip().upper()
    mapping = {
        "UNKNOWN": Confidence.UNKNOWN,
        "LOW": Confidence.LOW,
        "MEDIUM": Confidence.MEDIUM,
        "MODERATE": Confidence.MEDIUM,
        "HIGH": Confidence.HIGH,
        "CONFIRMED": Confidence.CONFIRMED,
    }
    return mapping.get(key, Confidence.UNKNOWN)


def _split_scalar_or_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    items: list[str] = []
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            if item is not None:
                for sub in str(item).split(","):
                    cleaned = sub.strip()
                    if cleaned:
                        items.append(cleaned)
    else:
        for sub in str(raw).split(","):
            cleaned = sub.strip()
            if cleaned:
                items.append(cleaned)
    return items


def normalize_cve_ids(raw: Any) -> list[str]:
    """Extract and uppercase unique CVE IDs from scalar/comma-string/list/null inputs."""
    seen: list[str] = []
    for item in _split_scalar_or_list(raw):
        for match in _CVE_RE.findall(item):
            cve = match.upper()
            if cve not in seen:
                seen.append(cve)
    return seen


def normalize_cwe_ids(raw: Any) -> list[str]:
    """Extract and uppercase unique CWE IDs from scalar/comma-string/list/null inputs."""
    seen: list[str] = []
    for item in _split_scalar_or_list(raw):
        for match in _CWE_RE.findall(item):
            cwe = match.upper()
            if cwe not in seen:
                seen.append(cwe)
    return seen
