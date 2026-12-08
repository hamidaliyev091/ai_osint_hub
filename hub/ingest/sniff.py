"""Content-first scanner format sniffing (filenames and MIME types are untrusted)."""

from __future__ import annotations

import json
import re
from typing import BinaryIO

from hub.ingest.json_stream import JSONDepthError, check_json_depth
from hub.ingest.models import SniffedFormat

__all__ = [
    "SNIFF_PREFIX_BYTES",
    "sniff_format",
    "sniff_stream",
]

SNIFF_PREFIX_BYTES = 16 * 1024
_UTF8_BOM = b"\xef\xbb\xbf"
_STRICT_JSON_ARRAY_RE = re.compile(rb"^\s*\[\s*(?:\{|])")
_XML_LEADING_RE = re.compile(rb"^\s*<(?:[?!]|[A-Za-z_])")

_BINARY_MAGICS = (
    b"\x7fELF",      # ELF executable
    b"MZ",           # PE/COFF executable
    b"PK\x03\x04",   # ZIP / OOXML
    b"%PDF-",        # PDF document
    b"\x1f\x8b",     # gzip stream
    b"\x89PNG\r\n",  # PNG image
)

_NUCLEI_KEYS = ("template-id", "templateID", "matcher-name", "matched-at")
_BBOT_STRONG_KEYS = ("scope_distance", "module_sequence", "resolved_hosts", "data_json", "scope_description")
_BBOT_KNOWN_EVENT_TYPES = frozenset({
    "SCAN",
    "FINISHED",
    "DNS_NAME",
    "IP_ADDRESS",
    "IP_RANGE",
    "ASN",
    "OPEN_TCP_PORT",
    "OPEN_UDP_PORT",
    "URL",
    "URL_UNVERIFIED",
    "URL_HINT",
    "HTTP_RESPONSE",
    "TECHNOLOGY",
    "FINDING",
    "VULNERABILITY",
    "VHOST",
    "VIRTUAL_HOST",
    "PROTOCOL",
    "STORAGE_BUCKET",
    "WAF",
    "EMAIL_ADDRESS",
    "WEB_PARAMETER",
    "CODE_REPOSITORY",
    "RAW_DNS_RECORD",
    "AZURE_TENANT",
})


def _strip_bom(data: bytes) -> bytes:
    return data[len(_UTF8_BOM) :] if data.startswith(_UTF8_BOM) else data


def _looks_binary(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:4096]:
        return True
    return any(data.startswith(magic) for magic in _BINARY_MAGICS)


def _classify_json_dict_keys(obj: dict) -> SniffedFormat | None:
    if any(k in obj for k in _NUCLEI_KEYS):
        return SniffedFormat.NUCLEI_JSONL
    if any(k in obj for k in ("scope_distance", "module_sequence")):
        return SniffedFormat.BBOT_JSONL
    if "type" in obj and (
        "data_json" in obj
        or "resolved_hosts" in obj
        or "scope_description" in obj
        or ("data" in obj and str(obj.get("type") or "").upper() in _BBOT_KNOWN_EVENT_TYPES)
    ):
        return SniffedFormat.BBOT_JSONL
    return None


def _classify_json_text_fallback(line: str) -> SniffedFormat | None:
    if any(f'"{k}"' in line for k in _NUCLEI_KEYS):
        return SniffedFormat.NUCLEI_JSONL
    if any(f'"{k}"' in line for k in _BBOT_STRONG_KEYS):
        return SniffedFormat.BBOT_JSONL
    if '"type"' in line and ('"data_json"' in line or '"resolved_hosts"' in line or '"data"' in line):
        return SniffedFormat.BBOT_JSONL
    return None


def sniff_format(prefix: bytes, *, max_lines: int = 25) -> SniffedFormat:
    """Determine scanner artifact format from leading bytes only."""
    cleaned = _strip_bom(prefix)
    if not cleaned.strip() or _looks_binary(cleaned):
        return SniffedFormat.UNKNOWN

    head = cleaned[:4096]
    trimmed = head.lstrip()
    low_trimmed = trimmed.lower()

    # Step 1: XML classification (Nmap XML vs unrelated XML such as RSS/SVG)
    if (
        low_trimmed.startswith(b"<?xml")
        or low_trimmed.startswith(b"<!doctype nmaprun")
        or low_trimmed.startswith(b"<nmaprun")
    ):
        if b"<nmaprun" in low_trimmed or b"<!doctype nmaprun" in low_trimmed:
            return SniffedFormat.NMAP_XML
        return SniffedFormat.UNKNOWN_XML
    if _XML_LEADING_RE.match(trimmed):
        return SniffedFormat.UNKNOWN_XML

    # Step 2: Strict JSON array detection (rejects Nuclei [WRN] / [INF] CLI banners)
    if _STRICT_JSON_ARRAY_RE.match(head):
        array_text = cleaned.decode("utf-8", errors="replace")
        stripped_arr = array_text.lstrip()
        if stripped_arr.startswith("[]") or any(f'"{k}"' in array_text for k in _NUCLEI_KEYS):
            return SniffedFormat.NUCLEI_JSON_ARRAY
        return SniffedFormat.UNKNOWN

    # Step 3: JSONL disambiguation over first 25 non-empty lines
    non_empty_checked = 0
    for raw_line in cleaned.splitlines():
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        non_empty_checked += 1
        if non_empty_checked > max_lines:
            break
        if not line.startswith("{"):
            continue
        # Bound depth check before json.loads
        try:
            check_json_depth(line)
            obj = json.loads(line)
        except (ValueError, RecursionError, JSONDepthError):
            fallback = _classify_json_text_fallback(line)
            if fallback is not None:
                return fallback
            continue
        if isinstance(obj, dict):
            classified = _classify_json_dict_keys(obj)
            if classified is not None:
                return classified
    return SniffedFormat.UNKNOWN


def sniff_stream(stream: BinaryIO, *, peek_bytes: int = SNIFF_PREFIX_BYTES) -> tuple[SniffedFormat, bytes]:
    """Read leading prefix bytes from ``stream`` and return ``(format, prefix_bytes)``."""
    prefix = stream.read(peek_bytes)
    return sniff_format(prefix), prefix
