"""Subdomain takeover detector (dangling CNAME/NS/MX + provider HTTP fingerprints)."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import quote

import httpx

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import url_in_scope
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import MAX_JSON_BYTES, decode_json, extract_host, fetch, fetch_safe, make_client

__all__ = ["collect", "PROVIDER_FINGERPRINTS", "resolve_dns_records"]

DOH_URL = "https://cloudflare-dns.com/dns-query"

PROVIDER_FINGERPRINTS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "aws_s3",
        (".s3.amazonaws.com", ".s3-website.", ".s3-website-"),
        ("nosuchbucket", "the specified bucket does not exist"),
    ),
    (
        "github_pages",
        (".github.io",),
        ("there isn't a github pages site here",),
    ),
    (
        "azure",
        (".azurewebsites.net", ".cloudapp.azure.com", ".blob.core.windows.net", ".trafficmanager.net"),
        ("404 web site not found", "the specified container does not exist", "error 404 - web app not found"),
    ),
    (
        "heroku",
        (".herokudns.com", ".herokuapp.com"),
        ("no such app", "herokucdn.com/error-pages/no-such-app"),
    ),
    (
        "fastly",
        (".fastly.net", ".fastlylb.net"),
        ("fastly error: unknown domain",),
    ),
    (
        "shopify",
        ("shops.myshopify.com", ".myshopify.com"),
        ("sorry, this shop is currently unavailable",),
    ),
    (
        "netlify",
        (".netlify.app", ".netlify.com"),
        ("not found - request id",),
    ),
    (
        "vercel",
        (".vercel.app", "cname.vercel-dns.com", ".now.sh"),
        ("the deployment could not be found", "deployment_not_found"),
    ),
    (
        "zendesk",
        (".zendesk.com",),
        ("help center closed", "this help center no longer exists"),
    ),
    (
        "readthedocs",
        (".readthedocs.io", ".readthedocs.org"),
        ("unknown to read the docs",),
    ),
    (
        "bitbucket",
        (".bitbucket.io",),
        ("repository not found",),
    ),
)


async def resolve_dns_records(
    host: str,
    *,
    client: httpx.AsyncClient,
) -> dict[str, list[str]]:
    """Query CNAME/NS/MX records via DNS-over-HTTPS JSON (mock-friendly)."""
    records: dict[str, list[str]] = {"CNAME": [], "NS": [], "MX": []}
    for rtype in ("CNAME", "NS", "MX"):
        url = f"{DOH_URL}?name={quote(host)}&type={rtype}"
        res = await fetch(client, url, max_bytes=MAX_JSON_BYTES)
        if not res.ok or res.status_code >= 400:
            continue
        try:
            payload = decode_json(res.body)
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        for ans in payload.get("Answer") or []:
            if not isinstance(ans, dict):
                continue
            val = str(ans.get("data") or "").strip().rstrip(".").lower()
            if val and val not in records[rtype]:
                records[rtype].append(val)
    return records


def _match_provider(records: dict[str, list[str]]) -> tuple[str, str]:
    candidates = [*records.get("CNAME", []), *records.get("NS", []), *records.get("MX", [])]
    for target in candidates:
        for provider, suffixes, _patterns in PROVIDER_FINGERPRINTS:
            if any(target == s.lstrip(".") or target.endswith(s) or s in target for s in suffixes):
                return provider, target
    return "", candidates[0] if candidates else ""


def _match_body_fingerprint(body_text: str) -> str:
    lower = body_text.lower()
    for provider, _suffixes, patterns in PROVIDER_FINGERPRINTS:
        if any(pat in lower for pat in patterns):
            return provider
    return ""


async def collect(
    params: dict[str, Any],
    *,
    timeout_sec: int = 30,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    raw_target = str(
        (params or {}).get("subdomain")
        or (params or {}).get("target")
        or (params or {}).get("domain")
        or ""
    ).strip()
    host = extract_host(raw_target)
    if not host or "." not in host:
        return BuiltinOutput(
            exit_code=1,
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=f"subdomain_takeover: invalid subdomain {raw_target!r}",
        )

    in_scope, reason = url_in_scope(host, scope, enforce_allowlist=True)
    if not in_scope:
        return BuiltinOutput(
            exit_code=-1,
            stderr=reason,
            error_code=ErrorCode.SCOPE_BLOCKED,
            error_message=reason,
        )

    async with make_client(timeout_sec=timeout_sec, scope=scope) as client:
        dns_client_headers = {"accept": "application/dns-json"}
        async with make_client(
            timeout_sec=min(15, max(3, timeout_sec)),
            headers=dns_client_headers,
            scope=scope,
        ) as doh_client:
            records = await resolve_dns_records(host, client=doh_client)

        cname_provider, matched_record = _match_provider(records)
        probed_url = ""
        status_code = 0
        body_provider = ""
        probe_error = ""

        for scheme in ("https", "http"):
            candidate_url = f"{scheme}://{host}/"
            res = await fetch_safe(
                client,
                candidate_url,
                scope=scope,
                enforce_allowlist=True,
                max_bytes=128 * 1024,
            )
            if res.error_code == ErrorCode.SCOPE_BLOCKED:
                return BuiltinOutput(
                    exit_code=-1,
                    stderr=res.error,
                    error_code=ErrorCode.SCOPE_BLOCKED,
                    error_message=res.error,
                )
            if res.ok:
                probed_url = res.url or candidate_url
                status_code = res.status_code
                body_text = res.body.decode("utf-8", errors="replace")
                body_provider = _match_body_fingerprint(body_text)
                break
            probe_error = res.error
            await asyncio.sleep(0)

    provider = body_provider or cname_provider
    takeover_confirmed = bool(
        (body_provider and (not cname_provider or body_provider == cname_provider))
        or (body_provider and status_code in (404, 410, 500, 502, 503, 200))
    )
    payload = {
        "subdomain": host,
        "upstream_origin": "subdomain_takeover",
        "cname_targets": records.get("CNAME", []),
        "ns_records": records.get("NS", []),
        "mx_records": records.get("MX", []),
        "matched_record": matched_record,
        "provider": provider,
        "takeover_confirmed": takeover_confirmed,
        "probed_url": probed_url,
        "status_code": status_code,
        "probe_error": probe_error if not probed_url else "",
    }
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
