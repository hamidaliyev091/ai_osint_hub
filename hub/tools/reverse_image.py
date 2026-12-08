"""Consent-gated BYOK reverse-image search & analyst link generation.

Hard privacy & epistemic guarantees:
* Private uploaded photos are NEVER auto-submitted to any external provider.
* External search requires BOTH configured BYOK credentials (``serpapi`` or
  ``tineye``) AND explicit per-image ``allow_external_upload=True``.
* Image payloads are re-encoded via Pillow to strip all EXIF, XMP, IPTC, GPS,
  and PNG text metadata before leaving the local machine.
* Zero facial-recognition identity search providers for private individuals.
* All returned URLs/domains are investigative leads (confidence <= 0.45),
  never identity proof.
"""

from __future__ import annotations

import hashlib
from typing import Any, Optional, Protocol
from urllib.parse import quote, urlsplit

import httpx

from hub import __version__ as HUB_VERSION
from hub.credentials import get_provider_values, provider_status
from hub.models import ScopeConfig
from hub.security.policy import assert_safe_host, url_in_scope
from hub.tools.visual_harvester import strip_image_metadata

__all__ = [
    "ReverseImageProvider",
    "SerpApiLensProvider",
    "TinEyeProvider",
    "strip_image_metadata",
    "build_analyst_reverse_links",
    "search_image",
    "search_image_params",
]

_DISALLOWED_BIOMETRIC_PROVIDERS = frozenset({
    "pimeyes", "clearview", "facecheck", "facial_recognition", "face_search",
})


def build_analyst_reverse_links(image_url: str) -> dict[str, str]:
    """Build manual one-click analyst reverse-search links for public URLs."""
    text = str(image_url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return {}
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return {}
    safe, _ = assert_safe_host(parts.hostname)
    if not safe:
        return {}
    encoded = quote(text, safe="")
    return {
        "google_lens": f"https://lens.google.com/uploadbyurl?url={encoded}",
        "tineye": f"https://tineye.com/search?url={encoded}",
        "bing_visual": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{encoded}",
    }


class ReverseImageProvider(Protocol):
    """Protocol for pluggable BYOK reverse-image adapters."""

    name: str

    async def search(
        self,
        *,
        image_bytes: Optional[bytes] = None,
        image_url: Optional[str] = None,
        filename: str = "image.png",
        api_key: str,
        timeout_sec: float = 20.0,
        transport: Any = None,
    ) -> list[dict[str, Any]]: ...


class SerpApiLensProvider:
    """Official SerpApi Google Lens API adapter (BYOK)."""

    name = "serpapi"
    endpoint = "https://serpapi.com/search.json"

    async def search(
        self,
        *,
        image_bytes: Optional[bytes] = None,
        image_url: Optional[str] = None,
        filename: str = "image.png",
        api_key: str,
        timeout_sec: float = 20.0,
        transport: Any = None,
    ) -> list[dict[str, Any]]:
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(timeout_sec, connect=min(5.0, timeout_sec)),
            "headers": {"User-Agent": f"AI-OSINT-Hub/{HUB_VERSION}"},
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            if image_bytes is not None:
                resp = await client.post(
                    self.endpoint,
                    data={"engine": "google_lens", "api_key": api_key},
                    files={"image": (filename, image_bytes, "image/png")},
                )
            elif image_url:
                resp = await client.get(
                    self.endpoint,
                    params={"engine": "google_lens", "url": image_url, "api_key": api_key},
                )
            else:
                raise ValueError("image_bytes or image_url is required")

        resp.raise_for_status()
        payload = resp.json() if resp.content else {}
        matches: list[dict[str, Any]] = []
        for entry in (payload.get("visual_matches") or [])[:25]:
            if not isinstance(entry, dict):
                continue
            link = str(entry.get("link") or entry.get("url") or "").strip()
            if not link.startswith(("http://", "https://")):
                continue
            host = (urlsplit(link).hostname or "").lower().removeprefix("www.")
            matches.append(
                {
                    "url": link,
                    "title": str(entry.get("title") or "").strip(),
                    "source": str(entry.get("source") or host).strip(),
                    "domain": host,
                    "score": float(entry.get("score") or 0.42),
                }
            )
        return matches


class TinEyeProvider:
    """Official TinEye REST API adapter (BYOK)."""

    name = "tineye"
    endpoint = "https://api.tineye.com/rest/search/"

    async def search(
        self,
        *,
        image_bytes: Optional[bytes] = None,
        image_url: Optional[str] = None,
        filename: str = "image.png",
        api_key: str,
        timeout_sec: float = 20.0,
        transport: Any = None,
    ) -> list[dict[str, Any]]:
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(timeout_sec, connect=min(5.0, timeout_sec)),
            "headers": {
                "User-Agent": f"AI-OSINT-Hub/{HUB_VERSION}",
                "X-API-Key": api_key,
            },
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            if image_bytes is not None:
                resp = await client.post(
                    self.endpoint,
                    files={"image": (filename, image_bytes, "image/png")},
                )
            elif image_url:
                resp = await client.post(
                    self.endpoint,
                    data={"image_url": image_url},
                )
            else:
                raise ValueError("image_bytes or image_url is required")

        resp.raise_for_status()
        payload = resp.json() if resp.content else {}
        raw_matches = ((payload.get("results") or {}).get("matches") or [])
        matches: list[dict[str, Any]] = []
        for entry in raw_matches[:25]:
            if not isinstance(entry, dict):
                continue
            backlinks = entry.get("backlinks") or []
            domain = str(entry.get("domain") or "").strip().lower()
            raw_score = float(entry.get("score") or 40.0)
            norm_score = min(0.45, max(0.15, raw_score / 100.0 if raw_score > 1.0 else raw_score))
            if isinstance(backlinks, list) and backlinks:
                for bl in backlinks[:3]:
                    if not isinstance(bl, dict):
                        continue
                    url = str(bl.get("url") or bl.get("backlink") or "").strip()
                    if not url.startswith(("http://", "https://")):
                        continue
                    host = (urlsplit(url).hostname or domain).lower().removeprefix("www.")
                    matches.append(
                        {
                            "url": url,
                            "title": str(bl.get("image_name") or "").strip(),
                            "source": host,
                            "domain": host,
                            "score": norm_score,
                        }
                    )
        return matches


_ADAPTERS: dict[str, ReverseImageProvider] = {
    "serpapi": SerpApiLensProvider(),
    "tineye": TinEyeProvider(),
}


def _select_provider(preferred: Optional[str] = None) -> tuple[str, str]:
    key = (preferred or "").strip().lower()
    if key in _DISALLOWED_BIOMETRIC_PROVIDERS:
        raise PermissionError(
            f"provider {preferred!r} rejected: facial-recognition identity providers are disabled"
        )
    if key:
        if key not in _ADAPTERS:
            raise ValueError(f"unsupported reverse-image provider: {preferred!r}")
        vals = get_provider_values(key)
        api_key = str(vals.get("api_key") or "").strip()
        if not api_key:
            raise PermissionError(f"reverse-image provider {key!r} API key is not configured")
        return key, api_key
    for candidate in ("serpapi", "tineye"):
        info = provider_status(candidate)
        if info.get("configured"):
            vals = get_provider_values(candidate)
            api_key = str(vals.get("api_key") or "").strip()
            if api_key:
                return candidate, api_key
    raise PermissionError(
        "no reverse-image BYOK provider configured (configure 'serpapi' or 'tineye')"
    )


async def search_image(
    *,
    image_bytes: Optional[bytes] = None,
    image_url: Optional[str] = None,
    filename: str = "seed_upload.png",
    provider: Optional[str] = None,
    allow_external_upload: bool = False,
    scope: Optional[ScopeConfig] = None,
    transport: Any = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Execute explicit-consent reverse-image search after stripping all metadata."""
    if not allow_external_upload:
        raise PermissionError(
            "external reverse-image search blocked: allow_external_upload=True is required per image"
        )
    if image_bytes is None and not image_url:
        raise ValueError("image_bytes or image_url is required")

    if image_url:
        try:
            parts = urlsplit(str(image_url).strip())
        except ValueError as exc:
            raise ValueError(f"invalid image_url: {image_url!r}") from exc
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError(f"unsupported image_url scheme: {image_url!r}")
        safe_host, reason = assert_safe_host(parts.hostname)
        if not safe_host:
            raise PermissionError(f"SSRF check blocked image_url: {reason}")
        if scope is not None:
            in_scope, scope_reason = url_in_scope(str(image_url), scope, enforce_allowlist=False)
            if not in_scope:
                raise PermissionError(scope_reason)

    provider_id, api_key = _select_provider(provider)
    source_hash = hashlib.sha256(image_bytes).hexdigest() if image_bytes is not None else ""
    stripped_bytes: Optional[bytes] = None
    if image_bytes is not None:
        stripped_bytes = strip_image_metadata(image_bytes, fmt="PNG")

    adapter = _ADAPTERS[provider_id]
    matches = await adapter.search(
        image_bytes=stripped_bytes,
        image_url=image_url if stripped_bytes is None else None,
        filename=filename or "seed_upload.png",
        api_key=api_key,
        timeout_sec=timeout_sec,
        transport=transport,
    )
    return {
        "provider": provider_id,
        "metadata_stripped": stripped_bytes is not None,
        "source_hash": source_hash,
        "image_url": image_url or "",
        "matches": matches,
        "analyst_links": build_analyst_reverse_links(image_url or "") if image_url else {},
        "lead_disclaimer": "Investigative visual similarity leads only — not identity proof.",
    }


async def search_image_params(
    params: dict[str, Any],
    *,
    timeout_sec: int = 45,
    scope: Optional[ScopeConfig] = None,
    transport: Any = None,
) -> dict[str, Any]:
    """Adapter entry point called by :mod:`hub.tools.builtin.reverse_image_search`."""
    return await search_image(
        image_bytes=params.get("image_bytes"),
        image_url=params.get("url") or params.get("image_url"),
        filename=str(params.get("filename") or "image.png"),
        provider=params.get("provider"),
        allow_external_upload=bool(params.get("allow_external_upload", False)),
        scope=scope,
        transport=transport,
        timeout_sec=float(timeout_sec),
    )
