"""Python-native passive HTTP header collector — SSRF-guarded, HTTPS-first with HTTP fallback."""

from __future__ import annotations

import asyncio
import html
import json
import re
from urllib.parse import urlsplit

import httpx

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import assert_safe_host
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin import _http as _shared_http
from hub.tools.builtin._http import (
    FetchResult,
    _assert_safe_host_offline,
    fetch_safe,
    is_connect_or_tls_error,
    make_client,
    resolve_proxy_url,
)

__all__ = ["collect"]

DEFAULT_TIMEOUT_SEC = 20
USER_AGENT = _shared_http.USER_AGENT
MAX_BODY_BYTES = 64 * 1024
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_REAL_HTTPX = httpx
_REAL_ASSERT_SAFE_HOST = assert_safe_host


def _split_host_and_port(raw_host: str) -> tuple[str, int | None]:
    """Parse ``host``, ``host:port``, ``[ipv6]``, or ``[ipv6]:port`` into ``(host, port)``."""
    text = str(raw_host or "").strip()
    if not text:
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return "", None
        host = text[1:end].strip().lower().rstrip(".")
        rest = text[end + 1 :].strip()
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
            return (host, port) if 1 <= port <= 65535 else ("", None)
        if not rest:
            return host, None
        return "", None
    if text.count(":") == 1:
        head, _, tail = text.rpartition(":")
        if tail.isdigit():
            port = int(tail)
            host = head.strip().lower().rstrip(".")
            return (host, port) if (host and 1 <= port <= 65535) else ("", None)
    return text.strip().lower().rstrip("."), None


def _format_netloc(host: str, port: int | None, scheme: str) -> str:
    formatted_host = f"[{host}]" if ":" in host else host
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return formatted_host
    return f"{formatted_host}:{port}"


def _extract_host(target: str) -> str:
    """Reduce a URL or ``host[:port]`` target to a bare hostname."""
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    host, _ = _split_host_and_port(text)
    return host


def _resolve_candidate_urls(target: str) -> tuple[list[str], str, ErrorCode | None, str]:
    """Return ordered root URLs to try plus normalized hostname.

    Explicit ``http://`` or ``https://`` URLs preserve their exact scheme. Bare
    hosts/subdomains try ``https://`` first and fall back to ``http://`` unless
    an explicit port ``80`` (HTTP only) or ``443`` (HTTPS only) is given.
    """
    text = str(target or "").strip()
    if not text:
        return [], "", None, "http_headers requires a non-empty 'target'"
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError:
            return [], "", None, f"http_headers received an invalid target: {target!r}"
        scheme = (parts.scheme or "").lower()
        if scheme not in {"http", "https"}:
            return [], "", ErrorCode.SCOPE_BLOCKED, f"unsupported URL scheme in target: {target!r}"
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if not host:
            return [], "", None, f"http_headers received an invalid target: {target!r}"
        try:
            port = parts.port
        except ValueError:
            return [], "", None, f"http_headers received an invalid target: {target!r}"
        return [f"{scheme}://{_format_netloc(host, port, scheme)}/"], host, None, ""

    base = text.split("/", 1)[0]
    host, port = _split_host_and_port(base)
    if not host:
        return [], "", None, f"http_headers received an invalid target: {target!r}"
    if port == 80:
        schemes: tuple[str, ...] = ("http",)
    elif port == 443:
        schemes = ("https",)
    else:
        schemes = ("https", "http")
    urls = [f"{scheme}://{_format_netloc(host, port, scheme)}/" for scheme in schemes]
    return urls, host, None, ""


def _title_from_body(body: bytes, content_type: str) -> str:
    if not body or "html" not in (content_type or "").lower():
        return ""
    text = body.decode("utf-8", errors="replace")
    match = _TITLE_RE.search(text)
    if not match:
        return ""
    return re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()[:300]


async def _collect_legacy_fake_httpx(
    host: str,
    candidate_urls: list[str],
    timeout_sec: int,
) -> BuiltinOutput:
    """Compatibility path when tests replace ``http_headers.httpx`` with a mock stub."""
    last_exc: Exception | None = None
    https_error = ""
    for idx, url in enumerate(candidate_urls):
        has_fallback = idx + 1 < len(candidate_urls)
        body = bytearray()
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_sec),
                follow_redirects=False,
                headers={"user-agent": USER_AGENT, "accept": "text/html,*/*"},
            ) as client:
                async with client.stream("GET", url) as response:
                    headers = {
                        str(key).lower(): str(value)
                        for key, value in response.headers.items()
                    }
                    content_type = headers.get("content-type", "")
                    if "html" in content_type.lower():
                        async for chunk in response.aiter_bytes():
                            body.extend(chunk)
                            if len(body) >= MAX_BODY_BYTES:
                                break
                    status_code = int(response.status_code)
            payload: dict[str, object] = {
                "url": url,
                "status_code": status_code,
                "headers": headers,
                "server": headers.get("server", ""),
                "content_type": content_type,
                "title": _title_from_body(bytes(body), content_type),
            }
            if https_error and url.startswith("http://"):
                payload["https_fallback"] = True
                payload["https_error"] = https_error
            return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
        except httpx.TimeoutException as exc:
            message = f"HTTP request timed out after {timeout_sec}s for {host}: {exc}"
            return BuiltinOutput(
                exit_code=-1, stderr=str(exc), error_code=ErrorCode.TIMEOUT,
                error_message=message,
            )
        except httpx.HTTPError as exc:
            last_exc = exc
            if url.startswith("https://"):
                https_error = f"{type(exc).__name__}: {exc}"
            if has_fallback:
                continue
    message = f"HTTP request failed for {host}: {type(last_exc).__name__}: {last_exc}"
    return BuiltinOutput(exit_code=1, stderr=str(last_exc or ""), error_message=message)


async def _collect_host(
    host: str,
    timeout_sec: int,
    *,
    candidate_urls: list[str] | None = None,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    proxy_url_val = resolve_proxy_url(scope=scope)
    proxy_scheme = urlsplit(proxy_url_val).scheme.lower() if proxy_url_val else ""
    if proxy_scheme == "socks5h":
        safe, reason = _assert_safe_host_offline(host)
    elif assert_safe_host is _REAL_ASSERT_SAFE_HOST:
        safe, reason = await asyncio.to_thread(_shared_http.assert_safe_host, host)
    else:
        safe, reason = await asyncio.to_thread(assert_safe_host, host)
    if not safe:
        return BuiltinOutput(
            exit_code=-1, stderr=reason, error_code=ErrorCode.SCOPE_BLOCKED,
            error_message=reason,
        )

    urls = list(candidate_urls) if candidate_urls else [f"https://{host}/", f"http://{host}/"]
    if httpx is not _REAL_HTTPX:
        return await _collect_legacy_fake_httpx(host, urls, timeout_sec)

    validate_fn = _shared_http.assert_safe_host if assert_safe_host is _REAL_ASSERT_SAFE_HOST else assert_safe_host
    last_res: FetchResult | None = None
    client = make_client(
        timeout_sec=timeout_sec,
        follow_redirects=False,
        headers={"accept": "text/html,*/*"},
        scope=scope,
    )
    async with client:
        https_error = ""
        for idx, url in enumerate(urls):
            has_fallback = idx + 1 < len(urls)
            res = await fetch_safe(
                client,
                url,
                validate=validate_fn,
                scope=scope,
                enforce_allowlist=False,
                follow_redirects=False,
                max_bytes=MAX_BODY_BYTES,
            )
            if res.ok:
                headers = res.headers
                content_type = headers.get("content-type", "")
                payload: dict[str, object] = {
                    "url": res.url or url,
                    "status_code": res.status_code,
                    "headers": headers,
                    "server": headers.get("server", ""),
                    "content_type": content_type,
                    "title": _title_from_body(res.body, content_type),
                }
                if https_error and str(payload["url"]).startswith("http://"):
                    payload["https_fallback"] = True
                    payload["https_error"] = https_error
                return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)

            last_res = res
            if res.error_code == ErrorCode.SCOPE_BLOCKED:
                return BuiltinOutput(
                    exit_code=-1,
                    stderr=res.error,
                    error_code=ErrorCode.SCOPE_BLOCKED,
                    error_message=res.error,
                )
            if res.error_code == ErrorCode.TIMEOUT:
                message = f"HTTP request timed out after {timeout_sec}s for {host}: {res.error}"
                return BuiltinOutput(
                    exit_code=-1,
                    stderr=res.error,
                    error_code=ErrorCode.TIMEOUT,
                    error_message=message,
                )
            if is_connect_or_tls_error(res) and has_fallback:
                if url.startswith("https://") and res.error:
                    https_error = str(res.error)
                continue
            break

    err_code = (last_res.error_code if last_res is not None else None) or ErrorCode.NETWORK_ERROR
    err_detail = last_res.error if last_res is not None else "connection failed"
    message = f"HTTP request failed for {host}: {err_detail}"
    return BuiltinOutput(
        exit_code=1,
        stderr=err_detail,
        error_code=err_code,
        error_message=message,
    )


async def collect(params: dict, *, timeout_sec: int, scope: ScopeConfig) -> BuiltinOutput:
    """GET ``https://<target>/`` (with HTTP fallback for bare hosts); redirects disabled."""
    target = str((params or {}).get("target") or "").strip()
    if not target:
        return BuiltinOutput(
            exit_code=2,
            stderr="missing required parameter: target",
            error_message="http_headers requires a non-empty 'target'",
        )
    urls, host, err_code, err_msg = _resolve_candidate_urls(target)
    if not urls or not host:
        return BuiltinOutput(
            exit_code=-1 if err_code == ErrorCode.SCOPE_BLOCKED else 2,
            stderr=err_msg,
            error_code=err_code,
            error_message=err_msg,
        )
    try:
        return await asyncio.wait_for(
            _collect_host(host, timeout_sec, candidate_urls=urls, scope=scope),
            timeout=timeout_sec,
        )
    except (asyncio.TimeoutError, TimeoutError):
        message = f"HTTP header collection timed out after {timeout_sec}s for {host}"
        return BuiltinOutput(
            exit_code=-1, stderr=message, error_code=ErrorCode.TIMEOUT,
            error_message=message,
        )
