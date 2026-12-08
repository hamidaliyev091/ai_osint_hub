"""Shared HTTP plumbing for the python-native passive collectors.

Every collector is zero-auth, https-first and *never raises*: network failures are
returned as classified :class:`BuiltinOutput` values by the collector wrapper.
This module only centralises the repetitive bits:

* a single User-Agent / timeout / client factory,
* bounded response-body reads (collectors must not slurp unbounded pages),
* :func:`fetch_safe` — the manual redirect loop used by target-site crawlers.
  Redirects are *not* followed by httpx; every hop is resolved manually and its
  host validated with :func:`hub.security.policy.assert_safe_host` **before** the
  request is issued, capped at three hops (SSRF guard).
"""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from hub import __version__ as HUB_VERSION
from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import assert_safe_host, is_public_ip, resolve_safe_ips, url_in_scope
from hub.security.redaction import register_secret, scrub_proxy_credentials
from hub.tools.builtin import BuiltinOutput

__all__ = [
    "USER_AGENT",
    "UA_PROFILES",
    "ALLOWED_PROXY_SCHEMES",
    "MAX_BODY_BYTES",
    "MAX_JSON_BYTES",
    "REDIRECT_STATUSES",
    "MAX_REDIRECT_HOPS",
    "_PinnedIPBackend",
    "FetchResult",
    "timeout_of",
    "validate_proxy_url",
    "resolve_proxy_url",
    "resolve_user_agent",
    "parse_retry_after",
    "make_client",
    "extract_host",
    "origin_of",
    "header_map",
    "read_limited",
    "fetch",
    "fetch_safe",
    "decode_json",
    "failure_output",
    "is_connect_or_tls_error",
]

USER_AGENT = f"AI-OSINT-Hub/{HUB_VERSION} (+https://github.com/hamidaliyev091/ai_osint_hub)"
UA_PROFILES: dict[str, str] = {
    "default": USER_AGENT,
    "browser": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "minimal": "Mozilla/5.0",
}
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
#: Bound for page/text bodies (photon crawler: root, robots.txt, sitemap.xml).
MAX_BODY_BYTES = 200 * 1024
#: Bound for JSON API payloads (GitHub events/repos can be a few hundred KB).
MAX_JSON_BYTES = 4 * 1024 * 1024
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 3
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_INTERNAL_EXACT_HOSTS = frozenset({"localhost", "metadata.google.internal", "instance-data"})
_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
_PINNED_HOST_IPS: contextvars.ContextVar[dict[str, tuple[str, ...]] | None] = (
    contextvars.ContextVar("_pinned_host_ips", default=None)
)


def _assert_safe_host_offline(host: str) -> tuple[bool, str]:
    """Offline SSRF host gate for ``socks5h://`` so no local DNS lookup leaks."""
    norm = str(host or "").strip().lower().rstrip(".").strip("[]")
    if not norm or "/" in norm or "@" in norm or any(ch.isspace() for ch in norm):
        return False, f"invalid or empty host: {host!r}"
    try:
        ipaddress.ip_address(norm)
    except ValueError:
        if norm in _INTERNAL_EXACT_HOSTS or norm.endswith(_INTERNAL_HOST_SUFFIXES):
            return False, f"blocked internal hostname {norm!r}"
        return True, f"offline SSRF check passed for {norm} via remote-DNS proxy"
    if not is_public_ip(norm):
        return False, f"blocked non-public IP address {norm}"
    return True, f"public IP address {norm}"


def _ip_version_sort_key(ip: str) -> tuple[int, str]:
    """Order IPv4 addresses ahead of IPv6 for deterministic dual-stack failover."""
    try:
        return (ipaddress.ip_address(str(ip).strip("[]")).version, str(ip))
    except ValueError:
        return (99, str(ip))


class _PinnedIPBackend(httpcore.AsyncNetworkBackend):
    """Wrap an httpcore AsyncNetworkBackend to connect strictly to SSRF-pinned IPs."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend):
        self._inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        pins = _PINNED_HOST_IPS.get()
        key = str(host or "").strip().lower().rstrip(".").strip("[]")
        if pins and key in pins:
            ordered_ips = sorted(pins[key], key=_ip_version_sort_key)
            last_exc: Exception | None = None
            per_ip_timeout = (
                max(0.5, float(timeout) / len(ordered_ips))
                if (timeout is not None and len(ordered_ips) > 1)
                else timeout
            )
            for ip in ordered_ips:
                if not is_public_ip(ip):
                    raise httpcore.ConnectError(f"pinned IP blocked as non-public: {ip!r}")
                try:
                    return await self._inner.connect_tcp(
                        host=ip,
                        port=port,
                        timeout=per_ip_timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except (
                    OSError,
                    httpcore.ConnectError,
                    httpcore.ConnectTimeout,
                    TimeoutError,
                    asyncio.TimeoutError,
                ) as exc:
                    last_exc = exc
            if last_exc is not None:
                raise last_exc
            raise httpcore.ConnectError(f"no pinned public IPs available for {host!r}")
        return await self._inner.connect_tcp(
            host=host,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(
            path=path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _ensure_pinned_transport(client: httpx.AsyncClient) -> bool:
    """Install ``_PinnedIPBackend`` on real ``httpx.AsyncHTTPTransport`` pools."""
    transport = getattr(client, "_transport", None)
    if not isinstance(transport, httpx.AsyncHTTPTransport):
        return False
    pool = getattr(transport, "_pool", None)
    backend = getattr(pool, "_network_backend", None)
    if backend is None:
        return False
    if not isinstance(backend, _PinnedIPBackend):
        pool._network_backend = _PinnedIPBackend(backend)
    return True


def timeout_of(timeout_sec: int) -> httpx.Timeout:
    """Timeout with a tighter connect bound, matching the collector contract."""
    total = max(1, int(timeout_sec or 1))
    return httpx.Timeout(total, connect=min(10, total))


def validate_proxy_url(raw: str | None) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES or not parsed.hostname:
        raise ValueError(
            f"Unsupported proxy URL {scrub_proxy_credentials(text)!r}; "
            f"allowed schemes: {sorted(ALLOWED_PROXY_SCHEMES)}"
        )
    if parsed.password:
        register_secret(parsed.password, "PROXY")
    return text


def resolve_proxy_url(scope: ScopeConfig | None = None, explicit: str | None = None) -> str | None:
    """Resolve egress proxy URL from explicit arg, ScopeConfig, or ``AI_OSINT_HUB_PROXY``."""
    for candidate in (
        explicit,
        getattr(scope, "proxy_url", None) if scope is not None else None,
        os.environ.get("AI_OSINT_HUB_PROXY"),
    ):
        validated = validate_proxy_url(candidate)
        if validated:
            return validated
    return None


def resolve_user_agent(scope: ScopeConfig | None = None, ua_profile: str | None = None) -> str:
    profile = str(
        ua_profile or (getattr(scope, "ua_profile", None) if scope is not None else None) or "default"
    ).strip().lower()
    return UA_PROFILES.get(profile, USER_AGENT)


def parse_retry_after(value: Any, *, cap_sec: int = 3600) -> int | None:
    """Parse HTTP ``Retry-After`` seconds or HTTP-date into a capped positive int."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    cap = max(1, int(cap_sec))
    try:
        secs = float(text)
        if secs <= 0:
            return 1
        return min(cap, max(1, int(round(secs))))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
    return min(cap, max(1, int(round(delta))))


def make_client(
    *,
    timeout_sec: int,
    follow_redirects: bool = False,
    headers: dict[str, str] | None = None,
    scope: ScopeConfig | None = None,
    proxy_url: str | None = None,
    ua_profile: str | None = None,
) -> httpx.AsyncClient:
    """Build the shared httpx client with OPSEC proxy, UA profile, and bounded timeouts."""
    effective_ua = resolve_user_agent(scope=scope, ua_profile=ua_profile)
    effective_proxy = resolve_proxy_url(scope=scope, explicit=proxy_url)
    merged = {"User-Agent": effective_ua, "Accept": "*/*"}
    if headers:
        merged.update({str(key): str(value) for key, value in headers.items()})
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_of(timeout_sec),
        "follow_redirects": follow_redirects,
        "headers": merged,
        "trust_env": False,
    }
    if effective_proxy:
        client_kwargs["proxy"] = effective_proxy
    client = httpx.AsyncClient(**client_kwargs)
    setattr(client, "_osint_proxy_url", effective_proxy)
    setattr(
        client,
        "_osint_proxy_scheme",
        urlsplit(effective_proxy).scheme.lower() if effective_proxy else "",
    )
    if not effective_proxy:
        _ensure_pinned_transport(client)
    return client


def extract_host(value: str) -> str:
    """Reduce a URL, ``host[:port]`` or bare host to a lowercase hostname."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return ""
    return text.strip().strip("[]").strip().lower().rstrip(".")


def origin_of(url: str) -> str:
    """Return ``scheme://netloc`` for an absolute URL (or "")."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def header_map(response: httpx.Response) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in response.headers.items()}


async def read_limited(response: httpx.Response, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` of the response body (stream friendly)."""
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body.extend(chunk)
        if len(body) >= max_bytes:
            break
    return bytes(body[:max_bytes])


@dataclass
class FetchResult:
    """One bounded HTTP fetch (possibly after safe manual redirects)."""

    url: str = ""
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    hops: list[str] = field(default_factory=list)
    error: str = ""
    error_code: ErrorCode | None = None
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return not self.error


async def fetch(client: httpx.AsyncClient, url: str,
                *, max_bytes: int = MAX_JSON_BYTES) -> FetchResult:
    """Plain bounded GET; redirect policy comes from the client configuration."""
    try:
        async with client.stream("GET", url) as response:
            body = await read_limited(response, max_bytes)
            return FetchResult(
                url=str(response.url),
                status_code=int(response.status_code),
                headers=header_map(response),
                body=body,
                truncated=len(body) >= max_bytes,
            )
    except httpx.TimeoutException as exc:
        return FetchResult(url=url,
                           error=scrub_proxy_credentials(f"request timed out: {type(exc).__name__}: {exc}"),
                           error_code=ErrorCode.TIMEOUT)
    except httpx.HTTPError as exc:
        return FetchResult(url=url,
                           error=scrub_proxy_credentials(f"HTTP request failed: {type(exc).__name__}: {exc}"),
                           error_code=ErrorCode.SPAWN_ERROR)


async def fetch_safe(client: httpx.AsyncClient, url: str,
                     *, validate: Callable[[str], tuple[bool, str]] = assert_safe_host,
                     scope: ScopeConfig | None = None,
                     enforce_allowlist: bool = False,
                     follow_redirects: bool = True,
                     max_hops: int = MAX_REDIRECT_HOPS,
                     max_bytes: int = MAX_BODY_BYTES,
                     method: str = "GET") -> FetchResult:
    """HTTP GET/HEAD ``url`` following redirects manually, validating every hop's host.

    ``client`` must be created with ``follow_redirects=False``. Redirects are
    only followed for http(s) and only after ``validate(host)`` and optional
    ``scope`` checks allow the hop.
    """
    http_method = "HEAD" if str(method or "GET").strip().upper() == "HEAD" else "GET"
    current = str(url or "").strip()
    hops: list[str] = []
    proxy_url_val = getattr(client, "_osint_proxy_url", None)
    proxy_active = bool(proxy_url_val)
    proxy_scheme = (
        str(getattr(client, "_osint_proxy_scheme", "") or "").lower()
        or (urlsplit(str(proxy_url_val)).scheme.lower() if proxy_active else "")
    )
    is_real_transport = False if proxy_active else _ensure_pinned_transport(client)
    for hop in range(max_hops + 1):
        try:
            scheme = urlsplit(current).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme not in _ALLOWED_SCHEMES:
            return FetchResult(url=current, hops=hops,
                               error=f"unsupported or unsafe URL scheme: {current!r}",
                               error_code=ErrorCode.SCOPE_BLOCKED)
        host = extract_host(current)
        if not host:
            return FetchResult(url=current, hops=hops,
                               error=f"invalid URL: {current!r}",
                               error_code=ErrorCode.SPAWN_ERROR)
        if scope is not None:
            in_scope, scope_reason = url_in_scope(
                current, scope, enforce_allowlist=enforce_allowlist,
            )
            if not in_scope:
                return FetchResult(url=current, hops=hops,
                                   error=f"scope guard blocked {current!r}: {scope_reason}",
                                   error_code=ErrorCode.SCOPE_BLOCKED)
        pinned_ips: list[str] = []
        if validate is assert_safe_host and proxy_scheme == "socks5h":
            safe, reason = _assert_safe_host_offline(host)
        elif validate is assert_safe_host:
            safe, pinned_ips, reason = await asyncio.to_thread(resolve_safe_ips, host)
        else:
            safe, reason = await asyncio.to_thread(validate, host)
            try:
                ipaddress.ip_address(host.strip("[]"))
                pinned_ips = [host.strip("[]")]
            except ValueError:
                pinned_ips = []
        if not safe:
            return FetchResult(url=current, hops=hops,
                               error=f"SSRF guard blocked host {host!r}: {reason}",
                               error_code=ErrorCode.SCOPE_BLOCKED)
        pin_key = host.strip().lower().rstrip(".").strip("[]")
        token = None
        stream_kwargs: dict[str, Any] = {}
        if is_real_transport and pinned_ips:
            token = _PINNED_HOST_IPS.set({pin_key: tuple(pinned_ips)})
            stream_kwargs["headers"] = {"Connection": "close"}
            if scheme == "https":
                stream_kwargs["extensions"] = {"sni_hostname": host}
        try:
            try:
                async with client.stream(http_method, current, **stream_kwargs) as response:
                    status = int(response.status_code)
                    headers = header_map(response)
                    final_url = str(response.url)
                    location = headers.get("location", "")
                    if follow_redirects and status in REDIRECT_STATUSES and location:
                        if hop >= max_hops:
                            return FetchResult(
                                url=final_url, status_code=status, headers=headers, hops=hops,
                                error=f"too many redirects (more than {max_hops})",
                                error_code=ErrorCode.SPAWN_ERROR,
                            )
                        target = urljoin(final_url, location)
                        if urlsplit(target).scheme.lower() not in _ALLOWED_SCHEMES:
                            return FetchResult(
                                url=final_url, status_code=status, headers=headers, hops=hops,
                                error=f"refusing non-http redirect to {target!r}",
                                error_code=ErrorCode.SCOPE_BLOCKED,
                            )
                        hops.append(target)
                        current = target
                        continue
                    body = b"" if http_method == "HEAD" else await read_limited(response, max_bytes)
                    return FetchResult(url=final_url, status_code=status, headers=headers,
                                       body=body, hops=hops,
                                       truncated=len(body) >= max_bytes)
            finally:
                if token is not None:
                    _PINNED_HOST_IPS.reset(token)
        except httpx.TimeoutException as exc:
            return FetchResult(url=current, hops=hops,
                               error=scrub_proxy_credentials(f"request timed out: {type(exc).__name__}: {exc}"),
                               error_code=ErrorCode.TIMEOUT)
        except (httpx.NetworkError, httpx.ProtocolError, OSError) as exc:
            return FetchResult(
                url=current,
                hops=hops,
                error=scrub_proxy_credentials(
                    f"network connection failed: {type(exc).__name__}: {exc}"
                ),
                error_code=ErrorCode.NETWORK_ERROR,
            )
        except httpx.HTTPError as exc:
            return FetchResult(url=current, hops=hops,
                               error=scrub_proxy_credentials(f"HTTP request failed: {type(exc).__name__}: {exc}"),
                               error_code=ErrorCode.SPAWN_ERROR)
    return FetchResult(url=current, hops=hops,
                       error=f"too many redirects (more than {max_hops})",
                       error_code=ErrorCode.SPAWN_ERROR)


def decode_json(body: bytes) -> Any:
    """Decode a JSON response body; raises ``ValueError`` on empty/invalid data."""
    text = (body or b"").decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("empty response body")
    try:
        return json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid JSON response: {exc}") from None


def is_connect_or_tls_error(result: FetchResult) -> bool:
    """Return True when ``result`` failed due to connection refusal, TLS, or network I/O."""
    return result.error_code == ErrorCode.NETWORK_ERROR


def failure_output(label: str, result: FetchResult, *, extra: str = "") -> BuiltinOutput:
    """Map a failed :class:`FetchResult` to a classified :class:`BuiltinOutput`."""
    code = result.error_code or ErrorCode.SPAWN_ERROR
    message = f"{label}: {result.error or 'request failed'}"
    if extra:
        message = f"{message}; {extra}"
    exit_code = -1 if code in {ErrorCode.TIMEOUT, ErrorCode.SCOPE_BLOCKED} else 1
    return BuiltinOutput(exit_code=exit_code, stderr=result.error or message,
                         error_code=code, error_message=message)
