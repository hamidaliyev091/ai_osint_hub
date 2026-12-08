"""Ingest-time secret redaction for untrusted scanner outputs and evidence blobs."""

from __future__ import annotations

import re
from typing import Any

from hub.security.redaction import redact as redact_registered_secrets

__all__ = [
    "redact_evidence_text",
    "redact_nmap_args",
    "redact_dict",
]

# Quoted HTTP header in curl commands: -H "Authorization: Bearer abc" / -H 'Cookie: a=b'
_QUOTED_HEADER_RE = re.compile(
    r"""(?i)(["'])(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token|Api-Key)\s*:\s*([^"'\r\n]+)(\1)"""
)

# Raw HTTP request/response header lines (supports both LF and CRLF)
_LINE_HEADER_RE = re.compile(
    r"(?im)^([ \t]*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token|Api-Key)\s*:\s*)([^\r\n]+)(?=\r?\n|\Z)"
)

# Inline Bearer / Basic auth tokens
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{6,})")
_BASIC_RE = re.compile(r"(?i)\b(Basic)\s+([A-Za-z0-9+/]{8,}={0,2})")

# JSON Web Tokens (three Base64URL segments starting with eyJ)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")

# Nmap --script-args block (quoted or unquoted)
_SCRIPT_ARGS_BLOCK_RE = re.compile(
    r"""(--script-args(?:-file)?(?:\s+|=))(?:"([^"]*)"|'([^']*)'|(\S+))"""
)
_SCRIPT_KV_RE = re.compile(r"([A-Za-z0-9_.-]+)=([^,\s\"']+)")

# Standalone sensitive Nmap script-arg keys anywhere in argv/output
_STANDALONE_NMAP_SECRET_RE = re.compile(
    r"(?i)\b(vulners\.apikey|creds\.snmp|snmpcommunity|smbpassword|smbhash|http-form-brute\.pass|mysql-brute\.pass|api[_-]?key|auth[_-]?token|password)\s*=\s*([^\s,;\"']+)"
)


def _scrub_script_args_match(match: re.Match[str]) -> str:
    prefix = match.group(1)
    if match.group(2) is not None:
        quote = '"'
        body = match.group(2)
    elif match.group(3) is not None:
        quote = "'"
        body = match.group(3)
    else:
        quote = ""
        body = match.group(4) or ""
    if "=" in body:
        redacted_body = _SCRIPT_KV_RE.sub(r"\1=[REDACTED]", body)
    else:
        redacted_body = "[REDACTED]" if body else ""
    return f"{prefix}{quote}{redacted_body}{quote}"


def redact_nmap_args(args: Any) -> str:
    """Scrub secrets from Nmap ``/nmaprun/@args`` before storage."""
    if args is None:
        return ""
    text = str(args)
    if not text:
        return ""
    text = _SCRIPT_ARGS_BLOCK_RE.sub(_scrub_script_args_match, text)
    text = _STANDALONE_NMAP_SECRET_RE.sub(r"\1=[REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _BEARER_RE.sub(r"\1 [REDACTED]", text)
    text = redact_registered_secrets(text)
    return text


def redact_evidence_text(text: Any) -> str:
    """Scrub HTTP auth headers, cookies, API keys, Bearer/Basic tokens, JWTs, and Nmap creds."""
    if text is None:
        return ""
    value = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else str(text)
    if not value:
        return ""
    value = _QUOTED_HEADER_RE.sub(r"\1\2: [REDACTED]\4", value)
    value = _LINE_HEADER_RE.sub(r"\1[REDACTED]", value)
    value = _BEARER_RE.sub(r"\1 [REDACTED]", value)
    value = _BASIC_RE.sub(r"\1 [REDACTED]", value)
    value = _JWT_RE.sub("[REDACTED_JWT]", value)
    value = redact_nmap_args(value)
    return value


def redact_dict(data: Any) -> Any:
    """Recursively redact strings inside dicts and lists."""
    if isinstance(data, str):
        return redact_evidence_text(data)
    if isinstance(data, bytes):
        return redact_evidence_text(data)
    if isinstance(data, dict):
        return {k: redact_dict(v) for k, v in data.items()}
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item) for item in data)
    return data
