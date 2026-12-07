"""Deterministic cloud bucket permutation + SSRF-safe public ACL exposure probe."""

from __future__ import annotations

import json
import re
from typing import Any

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import url_in_scope
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import fetch_safe, make_client

__all__ = ["collect", "bucket_stems", "MAX_PROBES"]

MAX_PROBES = 12
_BUCKET_CLEAN_RE = re.compile(r"[^a-z0-9-]+")
_LISTABLE_MARKERS = ("<listbucketresult", "<enumerationresults", '"kind": "storage#objects"')


def bucket_stems(target: str) -> list[str]:
    """Generate up to 4 clean deterministic S3/GCS/Azure-safe bucket stem slugs."""
    text = str(target or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1].split("/", 1)[0]
    if "." in text and " " not in text:
        stem = text.split(".", 1)[0]
    else:
        stem = text
    slug = _BUCKET_CLEAN_RE.sub("-", stem).strip("-")
    compact = slug.replace("-", "")
    if len(slug) < 3:
        return []
    candidates: list[str] = []
    for raw in (slug, compact, f"{slug}-assets", f"{slug}-backup"):
        clean = raw.strip("-")[:48]
        if len(clean) >= 3 and clean not in candidates:
            candidates.append(clean)
    return candidates[:4]


def _probe_urls(stems: list[str]) -> list[tuple[str, str]]:
    probes: list[tuple[str, str]] = []
    for slug in stems:
        probes.append(("aws_s3", f"https://{slug}.s3.amazonaws.com/"))
        probes.append(("gcs", f"https://storage.googleapis.com/{slug}/"))
        if compact := slug.replace("-", ""):
            probes.append(("azure_blob", f"https://{compact}.blob.core.windows.net/?comp=list"))
    return probes[:MAX_PROBES]


async def collect(
    params: dict[str, Any],
    *,
    timeout_sec: int = 30,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    raw_target = str(
        (params or {}).get("target")
        or (params or {}).get("organization")
        or (params or {}).get("domain")
        or ""
    ).strip()
    stems = bucket_stems(raw_target)
    if not stems:
        return BuiltinOutput(
            exit_code=1,
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=f"cloud_buckets: cannot derive valid bucket stem from {raw_target!r}",
        )

    if "." in raw_target and " " not in raw_target:
        ok, reason = url_in_scope(raw_target, scope, enforce_allowlist=True)
        if not ok:
            return BuiltinOutput(
                exit_code=-1,
                stderr=reason,
                error_code=ErrorCode.SCOPE_BLOCKED,
                error_message=reason,
            )

    findings: list[dict[str, Any]] = []
    async with make_client(timeout_sec=timeout_sec, scope=scope) as client:
        for provider, probe_url in _probe_urls(stems):
            res = await fetch_safe(
                client,
                probe_url,
                scope=scope,
                enforce_allowlist=False,
                max_bytes=64 * 1024,
            )
            if not res.ok:
                continue
            status = int(res.status_code)
            body_l = res.body.decode("utf-8", errors="replace").lower()
            if status == 200:
                is_listable = any(marker in body_l for marker in _LISTABLE_MARKERS)
                findings.append({
                    "provider": provider,
                    "url": probe_url,
                    "status_code": status,
                    "exposure": "public_listable" if is_listable else "public_readable",
                })
            elif status == 403:
                findings.append({
                    "provider": provider,
                    "url": probe_url,
                    "status_code": status,
                    "exposure": "exists_private",
                })

    payload = {
        "target": raw_target,
        "upstream_origin": "cloud_buckets",
        "stems_probed": stems,
        "findings": findings,
    }
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
