"""Ingest-time secret redaction for untrusted scanner outputs and evidence blobs."""

from __future__ import annotations

import re
from typing import Any

from hub.security.redaction import redact as redact_registered_secrets

__all__ = [
    "redact_evidence_text",
    "redact_nmap_args",
    "redact_dict",
    "redact_text_with_count",
    "redact_raw_artifact_bytes",
]

_SENSITIVE_HEADER_NAMES = (
    r"Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token|Api-Key"
)

# Quoted HTTP header in curl commands: -H "Authorization: Bearer abc" / -H 'Cookie: a=b'
_QUOTED_HEADER_RE = re.compile(
    rf"""(?i)(["'])({_SENSITIVE_HEADER_NAMES})\s*:\s*([^"'\r\n\\]+)(\1)"""
)

# JSON-escaped HTTP header lines inside single-line JSON/JSONL strings (e.g. \r\nCookie: sid=abc\r\n or "Cookie: sid=abc\r\n)
_JSON_ESCAPED_HEADER_RE = re.compile(
    rf"""(?i)((?:(?<=")|\\r\\n|\\n)[ \t]*(?:{_SENSITIVE_HEADER_NAMES})\s*:\s*)((?:[^\\"\r\n]|\\(?!r\\n|n|"))*)(?=\\r\\n|\\n|\"|$)"""
)

# JSON-escaped quoted headers inside curl-command (e.g. -H \"Cookie: sid=abc\")
_JSON_QUOTED_HEADER_RE = re.compile(
    rf"""(?i)(\\["'])({_SENSITIVE_HEADER_NAMES})\s*:\s*([^\\"'\r\n]+)(\1)"""
)

# Raw HTTP request/response header lines (supports both LF and CRLF)
_LINE_HEADER_RE = re.compile(
    rf"(?im)^([ \t]*(?:{_SENSITIVE_HEADER_NAMES})\s*:\s*)([^\r\n]+)(?=\r?\n|\Z)"
)

# Inline Bearer / Basic auth tokens
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{6,})")
_BASIC_RE = re.compile(r"(?i)\b(Basic)\s+([A-Za-z0-9+/]{8,}={0,2})")

# JSON Web Tokens (three Base64URL segments starting with eyJ)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")

# Nmap --script-args block (quoted, XML-entity &quot;/&apos;, or unquoted)
_SCRIPT_ARGS_BLOCK_RE = re.compile(
    r"""(--script-args(?:-file)?(?:\s+|=))(?:"([^"]*)"|'([^']*)'|&quot;([^&]*)&quot;|&apos;([^&]*)&apos;|(\S+))"""
)
_SCRIPT_KV_RE = re.compile(r"""([A-Za-z0-9_.-]+)=((?:(?!&quot;|&apos;|&lt;|&gt;)[^,\s\"'])+)""")

# Standalone sensitive Nmap script-arg keys anywhere in argv/output
_STANDALONE_NMAP_SECRET_RE = re.compile(
    r"(?i)\b(vulners\.apikey|creds\.snmp|snmpcommunity|smbpassword|smbhash|http-form-brute\.pass|mysql-brute\.pass|api[_-]?key|auth[_-]?token|password)\s*=\s*((?:(?!&quot;|&apos;|&lt;|&gt;)[^\s,;\"'<])+)"
)


def _scrub_script_args_match(match: re.Match[str]) -> str:
    prefix = match.group(1)
    if match.group(2) is not None:
        q_open, q_close, body = '"', '"', match.group(2)
    elif match.group(3) is not None:
        q_open, q_close, body = "'", "'", match.group(3)
    elif match.group(4) is not None:
        q_open, q_close, body = "&quot;", "&quot;", match.group(4)
    elif match.group(5) is not None:
        q_open, q_close, body = "&apos;", "&apos;", match.group(5)
    else:
        q_open, q_close, body = "", "", match.group(6) or ""
    if "=" in body:
        redacted_body = _SCRIPT_KV_RE.sub(r"\1=[REDACTED]", body)
    else:
        redacted_body = "[REDACTED]" if body else ""
    return f"{prefix}{q_open}{redacted_body}{q_close}"


def _redact_nmap_with_count(args: Any) -> tuple[str, int]:
    """Scrub secrets from Nmap ``/nmaprun/@args`` and return ``(text, redactions_applied)``."""
    if args is None:
        return "", 0
    text = str(args)
    if not text:
        return "", 0
    count = 0
    for pattern, repl in (
        (_SCRIPT_ARGS_BLOCK_RE, _scrub_script_args_match),
        (_STANDALONE_NMAP_SECRET_RE, r"\1=[REDACTED]"),
        (_JWT_RE, "[REDACTED_JWT]"),
        (_BEARER_RE, r"\1 [REDACTED]"),
    ):
        text, n = pattern.subn(repl, text)
        count += n
    scrubbed = redact_registered_secrets(text)
    if scrubbed != text:
        count += 1
        text = scrubbed
    return text, count


def redact_nmap_args(args: Any) -> str:
    """Scrub secrets from Nmap ``/nmaprun/@args`` before storage."""
    return _redact_nmap_with_count(args)[0]


def redact_text_with_count(text: Any) -> tuple[str, int]:
    """Scrub credentials/headers/JWTs/script-args and return ``(redacted_text, count)``."""
    if text is None:
        return "", 0
    value = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else str(text)
    if not value:
        return "", 0
    total = 0
    for pattern, repl in (
        (_JSON_ESCAPED_HEADER_RE, r"\1[REDACTED]"),
        (_JSON_QUOTED_HEADER_RE, r"\1\2: [REDACTED]\4"),
        (_QUOTED_HEADER_RE, r"\1\2: [REDACTED]\4"),
        (_LINE_HEADER_RE, r"\1[REDACTED]"),
        (_BEARER_RE, r"\1 [REDACTED]"),
        (_BASIC_RE, r"\1 [REDACTED]"),
        (_JWT_RE, "[REDACTED_JWT]"),
    ):
        value, n = pattern.subn(repl, value)
        total += n
    value, nmap_count = _redact_nmap_with_count(value)
    total += nmap_count
    return value, total


def redact_evidence_text(text: Any) -> str:
    """Scrub HTTP auth headers, cookies, API keys, Bearer/Basic tokens, JWTs, and Nmap creds."""
    return redact_text_with_count(text)[0]


def redact_raw_artifact_bytes(raw_bytes: bytes) -> tuple[bytes, int]:
    """Scrub live secrets from raw scanner artifact bytes before ProofPack v3 custody."""
    if not raw_bytes:
        return b"", 0
    redacted_text, count = redact_text_with_count(raw_bytes.decode("utf-8", errors="replace"))
    return redacted_text.encode("utf-8"), count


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
