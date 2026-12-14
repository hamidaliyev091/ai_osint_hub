"""Python-native passive DNS resolver (A/AAAA + DoH MX/TXT/DMARC/NS/SOA/CAA/CNAME/PTR)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
from typing import Any, Iterable

import httpx

from hub.models import ErrorCode, ScopeConfig
from hub.tools.builtin import BuiltinOutput

__all__ = ["collect"]

DEFAULT_TIMEOUT_SEC = 15
_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
_DOMAIN_RRTYPES = ("MX", "TXT", "NS", "SOA", "CAA", "CNAME")


def _resolve_blocking(target: str) -> list[tuple[str, str]]:
    """Resolve A/AAAA records for ``target``; returns sorted (ip, family) pairs."""
    infos: Iterable[Any] = socket.getaddrinfo(
        target, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
    )
    addresses: list[tuple[str, str]] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        ip = str(sockaddr[0]).strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        family = getattr(info[0], "name", str(info[0]))
        addresses.append((ip, family))
    addresses.sort(key=lambda item: (0 if item[1] == "AF_INET" else 1, item[0]))
    return addresses


_DEFAULT_RESOLVE_BLOCKING = _resolve_blocking


async def _query_doh_single(
    client: httpx.AsyncClient, name: str, rrtype: str
) -> list[str]:
    """Query public DNS-over-HTTPS JSON resolvers cleanly, returning answer strings."""
    for endpoint in _DOH_ENDPOINTS:
        try:
            resp = await client.get(
                endpoint,
                params={"name": name, "type": rrtype},
                headers={"Accept": "application/dns-json"},
            )
            if resp.status_code != 200:
                continue
            payload = resp.json()
        except Exception:  # noqa: BLE001 - DoH fallback must stay resilient
            continue
        answers = payload.get("Answer") if isinstance(payload, dict) else None
        if not isinstance(answers, list):
            return []
        values: list[str] = []
        for entry in answers:
            if not isinstance(entry, dict):
                continue
            raw_data = str(entry.get("data") or "").strip()
            if raw_data:
                values.append(raw_data)
        return values
    return []


async def _query_doh_records(target: str, timeout_sec: float) -> dict[str, list[str]]:
    """Fetch extended DNS resource records via DoH JSON (MX/TXT/DMARC/NS/SOA/CAA/CNAME/PTR)."""
    records: dict[str, list[str]] = {}
    is_ip = False
    reverse_name = ""
    try:
        ip_obj = ipaddress.ip_address(target)
        is_ip = True
        reverse_name = ip_obj.reverse_pointer
    except ValueError:
        pass

    timeout = httpx.Timeout(min(float(timeout_sec), 6.0), connect=2.5)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        if is_ip and reverse_name:
            ptrs = await _query_doh_single(client, reverse_name, "PTR")
            if not ptrs:
                try:
                    host, _, _ = await asyncio.to_thread(socket.gethostbyaddr, target)
                    if host:
                        ptrs = [host]
                except OSError:
                    ptrs = []
            if ptrs:
                records["PTR"] = ptrs
            return records

        tasks = {
            rrtype: _query_doh_single(client, target, rrtype)
            for rrtype in _DOMAIN_RRTYPES
        }
        tasks["DMARC"] = _query_doh_single(client, f"_dmarc.{target}", "TXT")
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for rrtype, value in zip(tasks.keys(), results):
            if isinstance(value, list) and value:
                records[rrtype] = value
    return records


_DEFAULT_QUERY_DOH = _query_doh_records


def _dnspython_rdata_text(rdata: Any, rrtype: str) -> str:
    """Format a dnspython RDATA entry cleanly without extra escaping noise."""
    if rrtype == "MX":
        exchange = str(getattr(rdata, "exchange", "") or "").rstrip(".")
        pref = getattr(rdata, "preference", None)
        if exchange and pref is not None:
            return f"{pref} {exchange}"
    if rrtype in {"TXT", "DMARC"} and hasattr(rdata, "strings"):
        chunks = []
        for part in getattr(rdata, "strings", ()) or ():
            if isinstance(part, (bytes, bytearray)):
                chunks.append(part.decode("utf-8", errors="replace"))
            else:
                chunks.append(str(part))
        return "".join(chunks)
    return str(rdata.to_text() if hasattr(rdata, "to_text") else rdata).strip()


def _query_dnspython_records(target: str, timeout_sec: float) -> dict[str, list[str]]:
    """Fallback UDP/TCP DNS resolver using dnspython when public DoH endpoints fail."""
    try:
        import dns.resolver
    except ImportError:
        return {}

    records: dict[str, list[str]] = {}
    is_ip = False
    reverse_name = ""
    try:
        ip_obj = ipaddress.ip_address(target)
        is_ip = True
        reverse_name = ip_obj.reverse_pointer
    except ValueError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.timeout = min(float(timeout_sec), 3.0)
    resolver.lifetime = min(float(timeout_sec), 5.0)

    def _resolve_rr(name: str, rrtype: str, label: str) -> list[str]:
        try:
            answer = resolver.resolve(name, rrtype)
        except Exception:  # noqa: BLE001 - missing RRtype / NXDOMAIN / timeout are non-fatal
            return []
        values: list[str] = []
        for rdata in answer:
            text = _dnspython_rdata_text(rdata, label)
            if text:
                values.append(text)
        return values

    if is_ip and reverse_name:
        ptrs = _resolve_rr(reverse_name, "PTR", "PTR")
        if ptrs:
            records["PTR"] = ptrs
        return records

    for rrtype in _DOMAIN_RRTYPES:
        vals = _resolve_rr(target, rrtype, rrtype)
        if vals:
            records[rrtype] = vals
    dmarc_vals = _resolve_rr(f"_dmarc.{target}", "TXT", "DMARC")
    if dmarc_vals:
        records["DMARC"] = dmarc_vals
    return records


_DEFAULT_QUERY_DNSPYTHON = _query_dnspython_records


async def collect(params: dict, *, timeout_sec: int, scope: ScopeConfig) -> BuiltinOutput:
    """Resolve ``params['target']`` via host resolver + passive DoH queries."""
    _ = scope  # passive resolution performs no outbound connection to target host
    target = str((params or {}).get("target") or "").strip()
    if not target:
        return BuiltinOutput(
            exit_code=2,
            stderr="missing required parameter: target",
            error_message="dns_lookup requires a non-empty 'target'",
        )

    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        pass

    addresses: list[tuple[str, str]] = []
    gai_exc: socket.gaierror | None = None
    if not is_ip:
        try:
            addresses = await asyncio.wait_for(
                asyncio.to_thread(_resolve_blocking, target), timeout=timeout_sec
            )
        except (asyncio.TimeoutError, TimeoutError):
            message = f"DNS resolution timed out after {timeout_sec}s for {target}"
            return BuiltinOutput(
                exit_code=-1, stderr=message, error_code=ErrorCode.TIMEOUT, error_message=message
            )
        except socket.gaierror as exc:
            gai_exc = exc
        except Exception as exc:  # noqa: BLE001 - a collector must never raise
            message = f"DNS resolution error for {target}: {type(exc).__name__}: {exc}"
            return BuiltinOutput(exit_code=1, stderr=message, error_message=message)

    records: dict[str, list[str]] = {}
    should_query_doh = (
        _resolve_blocking is _DEFAULT_RESOLVE_BLOCKING
        or _query_doh_records is not _DEFAULT_QUERY_DOH
        or is_ip
    )
    if should_query_doh:
        try:
            records = await asyncio.wait_for(
                _query_doh_records(target, timeout_sec), timeout=timeout_sec
            )
        except Exception:  # noqa: BLE001 - extended DoH records are additive
            records = {}
        if not records and (
            _query_doh_records is _DEFAULT_QUERY_DOH
            or _query_dnspython_records is not _DEFAULT_QUERY_DNSPYTHON
        ):
            try:
                records = await asyncio.wait_for(
                    asyncio.to_thread(_query_dnspython_records, target, timeout_sec),
                    timeout=timeout_sec,
                )
            except Exception:  # noqa: BLE001 - dnspython fallback is additive
                records = {}

    if gai_exc is not None and not records:
        message = f"DNS resolution failed for {target}: {gai_exc}"
        return BuiltinOutput(exit_code=1, stderr=message, error_message=message)

    payload: dict[str, Any] = {
        "target": target,
        "addresses": [{"ip": ip, "family": family} for ip, family in addresses],
    }
    if records:
        payload["records"] = records
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
