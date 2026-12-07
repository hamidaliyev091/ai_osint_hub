"""Lean P1 BYOK CTI reputation collectors (urlscan, GreyNoise, AbuseIPDB, AlienVault OTX)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import quote

from hub.models import ErrorCode, ScopeConfig
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import MAX_JSON_BYTES, decode_json, extract_host, fetch, make_client, parse_retry_after

__all__ = [
    "collect_urlscan",
    "collect_greynoise",
    "collect_abuseipdb",
    "collect_otx",
]


def _missing_key(label: str) -> BuiltinOutput:
    return BuiltinOutput(
        exit_code=1,
        error_code=ErrorCode.AUTHORIZATION_REQUIRED,
        error_message=f"{label} API key not configured; configure credentials via 'python -m hub.cli auth set'",
    )


def _norm_target(params: dict[str, Any]) -> tuple[str, str]:
    raw = str(
        (params or {}).get("ip")
        or (params or {}).get("domain")
        or (params or {}).get("target")
        or ""
    ).strip()
    host = extract_host(raw)
    if not host:
        return "", ""
    try:
        return "ip", str(ipaddress.ip_address(host))
    except ValueError:
        return "domain", host


async def _get_json(
    *,
    url: str,
    headers: dict[str, str],
    timeout_sec: int,
    scope: ScopeConfig | None,
    label: str,
) -> tuple[dict[str, Any] | None, BuiltinOutput | None]:
    async with make_client(timeout_sec=timeout_sec, headers=headers, scope=scope) as client:
        res = await fetch(client, url, max_bytes=MAX_JSON_BYTES)
    if res.status_code in (429, 503):
        return None, BuiltinOutput(
            exit_code=1,
            stderr=f"{label} HTTP {res.status_code}",
            error_code=ErrorCode.RATE_LIMITED,
            error_message=f"{label} rate limited (HTTP {res.status_code})",
            retry_after_sec=parse_retry_after(res.headers.get("retry-after")),
        )
    if not res.ok:
        return None, BuiltinOutput(
            exit_code=1,
            stderr=res.error,
            error_code=res.error_code or ErrorCode.SPAWN_ERROR,
            error_message=f"{label}: {res.error}",
        )
    if res.status_code == 404:
        return {}, None
    if res.status_code >= 400:
        return None, BuiltinOutput(
            exit_code=1,
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=f"{label}: HTTP {res.status_code}",
        )
    try:
        parsed = decode_json(res.body)
        return (parsed if isinstance(parsed, dict) else {}), None
    except ValueError as exc:
        return None, BuiltinOutput(
            exit_code=1,
            error_code=ErrorCode.PARSE_ERROR,
            error_message=f"{label}: {exc}",
        )


async def collect_urlscan(
    params: dict[str, Any], *, timeout_sec: int = 25, scope: ScopeConfig | None = None
) -> BuiltinOutput:
    from hub.credentials import get_secret

    api_key = get_secret("urlscan", "api_key")
    if not api_key:
        return _missing_key("urlscan")
    kind, val = _norm_target(params)
    if not val:
        return BuiltinOutput(exit_code=1, error_code=ErrorCode.SPAWN_ERROR, error_message="urlscan: invalid target")

    query = f"ip:{val}" if kind == "ip" else f"domain:{val}"
    doc, err = await _get_json(
        url=f"https://urlscan.io/api/v1/search/?q={quote(query)}&size=10",
        headers={"API-Key": api_key},
        timeout_sec=timeout_sec,
        scope=scope,
        label="urlscan_lookup",
    )
    if err is not None:
        return err

    results = (doc or {}).get("results") or []
    malicious = any(bool((r.get("verdicts") or {}).get("overall", {}).get("malicious")) for r in results if isinstance(r, dict))
    ips = sorted({str((r.get("page") or {}).get("ip") or "") for r in results if isinstance(r, dict) and (r.get("page") or {}).get("ip")})[:10]
    urls = sorted({str((r.get("page") or {}).get("url") or "") for r in results if isinstance(r, dict) and (r.get("page") or {}).get("url")})[:10]
    return BuiltinOutput(
        stdout=json.dumps({
            "source": "urlscan_lookup",
            "upstream_origin": "urlscan.io",
            "target": val,
            "target_kind": kind,
            "malicious": malicious,
            "result_count": len(results),
            "ips": ips,
            "urls": urls,
        }, sort_keys=True),
        exit_code=0,
    )


async def collect_greynoise(
    params: dict[str, Any], *, timeout_sec: int = 25, scope: ScopeConfig | None = None
) -> BuiltinOutput:
    from hub.credentials import get_secret

    api_key = get_secret("greynoise", "api_key")
    if not api_key:
        return _missing_key("greynoise")
    kind, val = _norm_target(params)
    if kind != "ip":
        return BuiltinOutput(exit_code=1, error_code=ErrorCode.SPAWN_ERROR, error_message="greynoise: IP target required")

    doc, err = await _get_json(
        url=f"https://api.greynoise.io/v3/community/{quote(val)}",
        headers={"key": api_key, "Accept": "application/json"},
        timeout_sec=timeout_sec,
        scope=scope,
        label="greynoise_lookup",
    )
    if err is not None:
        return err

    cls = str((doc or {}).get("classification") or "unknown").lower()
    malicious = cls == "malicious" or bool((doc or {}).get("noise")) and cls != "benign"
    return BuiltinOutput(
        stdout=json.dumps({
            "source": "greynoise_lookup",
            "upstream_origin": "greynoise.io",
            "target": val,
            "target_kind": "ip",
            "malicious": malicious,
            "classification": cls,
            "tags": [cls] if cls and cls != "unknown" else [],
            "name": str((doc or {}).get("name") or ""),
        }, sort_keys=True),
        exit_code=0,
    )


async def collect_abuseipdb(
    params: dict[str, Any], *, timeout_sec: int = 25, scope: ScopeConfig | None = None
) -> BuiltinOutput:
    from hub.credentials import get_secret

    api_key = get_secret("abuseipdb", "api_key")
    if not api_key:
        return _missing_key("abuseipdb")
    kind, val = _norm_target(params)
    if kind != "ip":
        return BuiltinOutput(exit_code=1, error_code=ErrorCode.SPAWN_ERROR, error_message="abuseipdb: IP target required")

    doc, err = await _get_json(
        url=f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(val)}&maxAgeInDays=90",
        headers={"Key": api_key, "Accept": "application/json"},
        timeout_sec=timeout_sec,
        scope=scope,
        label="abuseipdb_lookup",
    )
    if err is not None:
        return err

    data = (doc or {}).get("data") or {}
    score = int(data.get("abuseConfidenceScore") or 0)
    malicious = score >= 50
    return BuiltinOutput(
        stdout=json.dumps({
            "source": "abuseipdb_lookup",
            "upstream_origin": "abuseipdb.com",
            "target": val,
            "target_kind": "ip",
            "malicious": malicious,
            "abuse_score": score,
            "reports": int(data.get("totalReports") or 0),
            "isp": str(data.get("isp") or ""),
        }, sort_keys=True),
        exit_code=0,
    )


async def collect_otx(
    params: dict[str, Any], *, timeout_sec: int = 25, scope: ScopeConfig | None = None
) -> BuiltinOutput:
    from hub.credentials import get_secret

    api_key = get_secret("otx", "api_key")
    if not api_key:
        return _missing_key("otx")
    kind, val = _norm_target(params)
    if not val:
        return BuiltinOutput(exit_code=1, error_code=ErrorCode.SPAWN_ERROR, error_message="otx: invalid target")

    ep = f"IPv4/{quote(val)}/general" if kind == "ip" else f"domain/{quote(val)}/general"
    doc, err = await _get_json(
        url=f"https://otx.alienvault.com/api/v1/indicators/{ep}",
        headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
        timeout_sec=timeout_sec,
        scope=scope,
        label="otx_lookup",
    )
    if err is not None:
        return err

    pulses = int(((doc or {}).get("pulse_info") or {}).get("count") or 0)
    return BuiltinOutput(
        stdout=json.dumps({
            "source": "otx_lookup",
            "upstream_origin": "alienvault_otx",
            "target": val,
            "target_kind": kind,
            "malicious": pulses > 0,
            "pulse_count": pulses,
            "reputation": (doc or {}).get("reputation"),
        }, sort_keys=True),
        exit_code=0,
    )
