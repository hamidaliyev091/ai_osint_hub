"""Code-enforced collection scope policy — deterministic, no LLM involved.

This module is the single authority on *whether a capability may run* and on
*which hosts a network-facing collector may touch*. It is called by
:class:`hub.tools.runtime.ToolRuntime` before any subprocess is spawned and by
the Python-native collectors before any socket is opened, so a prompt-injected
plan can never widen its own blast radius.

Rules (evaluated in this order):
  1. ``INTRUSIVE_BLOCKED`` capabilities are denied unless intrusive execution is
     explicitly enabled.
  2. ``authorization_required`` capabilities are denied unless authorized tools
     are explicitly enabled.
  3. ``ACTIVE_RECON`` is denied when the scope disables active reconnaissance.
  4. Deny-listed domains/entities always win (all execution modes).
  5. Literal private/loopback/link-local/multicast/reserved IP targets are
     denied when ``scope.block_private_addresses`` is set.
  6. ``ACTIVE_RECON`` host targets must match ``allow_domains`` (equal or
     subdomain) or be an IP listed in ``allow_ips``.
  7. ``ACTIVE_RECON`` target entities must match ``allow_entities``.
  8. Otherwise allowed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from datetime import datetime
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

import idna
from pydantic import BaseModel, ConfigDict

from hub.models import (
    EntityType,
    ErrorCode,
    ExecutionMode,
    ImpactLevel,
    OperationalProfile,
    PolicyAuditEvent,
    ScopeConfig,
    ToolCapability,
    short_id,
    utc_now,
)
from hub.security.signing import GENESIS_HASH, canonical_json_bytes, chain_hash
from hub.tools.base import infer_value_type

__all__ = [
    "PolicyDecision",
    "SCOPED_ACTIVE_TOOLS",
    "THIRD_PARTY_PLATFORM_HOSTS",
    "extract_targets",
    "check_capability",
    "build_policy_audit_event",
    "is_public_ip",
    "is_third_party_platform_host",
    "has_explicit_scope_boundary",
    "host_explicitly_allowlisted",
    "host_in_scope",
    "url_in_scope",
    "url_denied",
    "asn_in_scope",
    "resolve_safe_ips",
    "assert_safe_host",
]

SCOPED_ACTIVE_TOOLS: frozenset[str] = frozenset({
    "ffuf_fuzz",
    "nuclei_scan",
    "nmap",
    "nmap_scan",
    "whatweb",
    "photon_crawler",
})

THIRD_PARTY_PLATFORM_HOSTS: frozenset[str] = frozenset({
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitlab.com",
    "bitbucket.org",
    "gravatar.com",
    "wp.com",
    "gmail.com",
    "googlemail.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "microsoft.com",
    "yahoo.com",
    "ymail.com",
    "icloud.com",
    "apple.com",
    "proton.me",
    "protonmail.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "aol.com",
    "gmx.com",
    "gmx.net",
    "medium.com",
    "twitter.com",
    "x.com",
    "twimg.com",
    "instagram.com",
    "cdninstagram.com",
    "facebook.com",
    "fb.com",
    "fbcdn.net",
    "linkedin.com",
    "licdn.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "tiktok.com",
    "reddit.com",
    "redd.it",
    "redditstatic.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "t.me",
    "telegram.org",
    "telegram.me",
    "twitch.tv",
    "pinterest.com",
    "pinimg.com",
    "mastodon.social",
    "threads.net",
    "vk.com",
    "steam.com",
    "steamcommunity.com",
    "dev.to",
    "substack.com",
    "tumblr.com",
    "flickr.com",
    "vimeo.com",
    "spotify.com",
    "soundcloud.com",
    "keybase.io",
    "about.me",
    "linktr.ee",
    "patreon.com",
    "ko-fi.com",
    "behance.net",
    "dribbble.com",
    "stackoverflow.com",
    "stackexchange.com",
    "quora.com",
    "wikipedia.org",
    "wikimedia.org",
    "npmjs.com",
    "pypi.org",
    "docker.com",
    "cloudflare.com",
    "cloudfront.net",
    "fastly.net",
    "akamaihd.net",
    "jsdelivr.net",
    "unpkg.com",
    "imgur.com",
    "giphy.com",
    "cloudinary.com",
})

# Parameter formats / names that carry a network location target.
_HOST_FORMATS = {"hostname", "domain", "subdomain", "ip", "ipv4", "ipv6", "url", "url_or_domain"}
_URL_PARAM_NAMES = {"url", "urls", "target_url", "endpoint"}
_HOST_PARAM_NAMES = {
    "target", "targets", "host", "hosts", "hostname", "domain", "domains",
    "subdomain", "url", "urls", "ip", "address",
}
_FLEX_TARGET_FORMATS = frozenset({"domain_or_org", "repo_or_url"})


class PolicyDecision(BaseModel):
    """Outcome of one deterministic pre-spawn policy evaluation."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    error_code: Optional[ErrorCode] = None
    reason: str = ""
    rule_reason_code: str = "ALLOWED"
    roe_id: str = ""
    roe_signer_key_id: str = ""
    roe_trust_status: str = ""


_PROFILE_RANK = {
    OperationalProfile.PASSIVE: 0,
    OperationalProfile.STANDARD: 1,
    OperationalProfile.DEEP: 2,
}


# ════════════════════════════════════════════════════════════════════════
# Host / IP helpers
# ════════════════════════════════════════════════════════════════════════

def _as_ip(value: Any) -> Optional[ipaddress._BaseAddress]:
    """Parse an IP literal; return None for non-address values."""
    text = str(value or "").strip().strip("[]")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _normalise_host(value: Any) -> str:
    """Normalise a URL/host/``host:port`` value into a bare lowercase hostname."""
    text = str(value or "").strip().strip("\"'")
    if not text:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    elif text.startswith("["):  # bracketed IPv6 literal
        end = text.find("]")
        text = text[1:end] if end > 0 else text[1:]
    elif text.count(":") == 1:
        head, _, tail = text.rpartition(":")
        if tail.isdigit():
            text = head
    text = text.strip().strip("[]").strip().lower().rstrip(".")
    if not text or "/" in text or "@" in text or any(char.isspace() for char in text):
        return ""
    if _as_ip(text) is None and (not text.isascii() or "xn--" in text):
        try:
            text = idna.encode(text, uts46=True, transitional=False).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError):
            return ""
    return text


def _normalise_domain_entry(entry: Any) -> str:
    """Normalise an allow/deny domain entry, tolerating wildcard prefixes."""
    text = str(entry or "").strip().lower()
    if text.startswith("*."):
        text = text[2:]
    return _normalise_host(text)


def _host_matches_domain(host: str, domain: str) -> bool:
    return bool(host) and bool(domain) and (host == domain or host.endswith("." + domain))


def is_third_party_platform_host(host: str) -> bool:
    """True when ``host`` belongs to a protected third-party platform/CDN/avatar host."""
    normalised = _normalise_host(host)
    if not normalised:
        return False
    return any(_host_matches_domain(normalised, domain) for domain in THIRD_PARTY_PLATFORM_HOSTS)


def has_explicit_scope_boundary(scope: ScopeConfig, *, roe_id: str = "") -> bool:
    """True when an explicit network/entity scope allowlist or signed RoE is set."""
    return bool(
        scope.allow_domains
        or scope.allow_ips
        or scope.allow_cidrs
        or scope.allow_entities
        or roe_id
        or scope.roe is not None
    )


def host_explicitly_allowlisted(
    host: str,
    scope: ScopeConfig,
    *,
    urls: Iterable[str] = (),
) -> bool:
    """True when a host (incl. third-party platform hosts) is explicitly allowlisted."""
    normalised = _normalise_host(host)
    if not normalised:
        return False
    if scope.allow_domains and _host_allowed(normalised, scope):
        return True
    if scope.roe is not None and scope.roe.allow_domains:
        roe_domains = [
            entry for entry in (_normalise_domain_entry(item) for item in scope.roe.allow_domains)
            if entry
        ]
        if any(_host_matches_domain(normalised, domain) for domain in roe_domains):
            return True
    entity_entries = list(scope.allow_entities or [])
    if scope.roe is not None and scope.roe.allow_entities:
        entity_entries.extend(scope.roe.allow_entities)
    host_types = {EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.IP}
    url_list = [str(u).strip() for u in urls if str(u or "").strip()]
    for entry in entity_entries:
        text = str(entry or "").strip()
        if not text:
            continue
        if _entity_entry_matches(text, normalised, host_types):
            return True
        prefix, sep, rest = text.partition(":")
        candidate_url = rest.strip() if (sep and prefix.strip().lower() == "url") else text
        if "://" in candidate_url and _normalise_host(candidate_url) == normalised:
            if not url_list or any(_normalise_host(u) == normalised for u in url_list):
                return True
    return False


def is_public_ip(value: Any) -> bool:
    """True only for globally routable unicast addresses.

    Rejects loopback, private (RFC1918 / ULA), link-local (incl. cloud metadata
    169.254.169.254), multicast, reserved, unspecified and non-global ranges.
    """
    address = _as_ip(value)
    if address is None:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return is_public_ip(str(address.ipv4_mapped))
    if (address.is_private or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved or address.is_unspecified):
        return False
    return address.is_global


def _ip_sort_key(addr: str) -> tuple[int, str]:
    parsed = _as_ip(addr)
    return (parsed.version if parsed is not None else 99, addr)


def resolve_safe_ips(host: str) -> tuple[bool, list[str], str]:
    """Resolve every A/AAAA record for ``host`` and return verified public IPs.

    DNS failures and mixed public/non-public record sets fail closed.
    """
    normalised = _normalise_host(host)
    if not normalised:
        return False, [], f"invalid or empty host: {host!r}"
    address = _as_ip(normalised)
    if address is not None:
        if is_public_ip(normalised):
            return True, [normalised], f"public IP address {normalised}"
        return False, [], f"blocked non-public IP address {normalised}"
    try:
        infos = socket.getaddrinfo(normalised, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        return False, [], f"DNS resolution failed for {normalised}: {exc}"
    addresses = sorted(
        {
            str(info[4][0]).split("%", 1)[0]
            for info in infos
            if info and info[4]
        },
        key=_ip_sort_key,
    )
    if not addresses:
        return False, [], f"no addresses resolved for {normalised}"
    blocked = [value for value in addresses if not is_public_ip(value)]
    if blocked:
        return (
            False,
            [],
            f"host {normalised} resolves to non-public address(es): {', '.join(blocked[:5])}",
        )
    return (
        True,
        addresses,
        f"host {normalised} resolves to public address(es): {', '.join(addresses[:5])}",
    )


def assert_safe_host(host: str) -> tuple[bool, str]:
    """Resolve every A/AAAA record for ``host``; safe only if all are public.

    This is the SSRF guard used by network collectors. DNS failures fail closed.
    """
    safe, _, reason = resolve_safe_ips(host)
    return safe, reason


# ════════════════════════════════════════════════════════════════════════
# Target extraction
# ════════════════════════════════════════════════════════════════════════

def extract_targets(capability: ToolCapability, params: dict[str, Any]) -> list[str]:
    """Return the network-location targets (hosts/IPs) declared by ``params``.

    Only parameters whose format/name denotes a host are considered; URLs are
    reduced to their hostname. Order-preserving, de-duplicated.
    """
    targets: list[str] = []
    values: dict[str, Any] = params if isinstance(params, dict) else {}
    for name, spec in capability.parameters.items():
        if name not in values or values[name] is None:
            continue
        fmt = (spec.format or "").strip().lower()
        hostish = (
            fmt in _HOST_FORMATS
            or fmt in _FLEX_TARGET_FORMATS
            or name.strip().lower() in _HOST_PARAM_NAMES
        )
        if not hostish:
            continue
        raw_values = values[name] if isinstance(values[name], (list, tuple)) else [values[name]]
        for raw_value in raw_values:
            host = _normalise_host(raw_value)
            if host and host not in targets:
                targets.append(host)
    return targets


def _param_entity_types(name: str, spec: Any) -> set[EntityType]:
    types: set[EntityType] = set()
    for candidate in (getattr(spec, "format", "") or "", name):
        text = str(candidate or "").strip()
        if not text:
            continue
        try:
            types.add(EntityType.coerce(text))
        except ValueError:
            continue
    return types


def _entity_values(capability: ToolCapability,
                   params: dict[str, Any]) -> list[tuple[str, set[EntityType]]]:
    """All scalar parameter values plus the entity types they may represent."""
    collected: list[tuple[str, set[EntityType]]] = []
    values: dict[str, Any] = params if isinstance(params, dict) else {}
    for name, spec in capability.parameters.items():
        if name not in values or values[name] is None:
            continue
        raw_values = values[name] if isinstance(values[name], (list, tuple)) else [values[name]]
        for raw_value in raw_values:
            if isinstance(raw_value, bool) or raw_value is None:
                continue
            text = str(raw_value).strip()
            if not text:
                continue
            types = _param_entity_types(name, spec)
            try:
                types.add(infer_value_type(text))
            except (ValueError, TypeError):
                pass
            collected.append((text, types))
    return collected


def _entity_entry_matches(entry: Any, value: str, types: set[EntityType]) -> bool:
    """Match one allow/deny entry against a value (``value`` or ``type:value``)."""
    text = str(entry or "").strip()
    if not text:
        return False
    candidate = value.strip().lower()
    prefix, separator, rest = text.partition(":")
    if separator:
        try:
            entry_type: Optional[EntityType] = EntityType.coerce(prefix)
        except ValueError:
            entry_type = None
        if entry_type is not None:
            if rest.strip().lower() != candidate:
                return False
            return entry_type in types
    return text.lower() == candidate


def _entity_hosts(values: list[tuple[str, set[EntityType]]]) -> list[str]:
    """Derive hostnames from entity values (emails, URLs, domains)."""
    hosts: list[str] = []
    for value, types in values:
        host = ""
        if EntityType.EMAIL in types and "@" in value:
            host = _normalise_host(value.rsplit("@", 1)[-1])
        elif types & {EntityType.URL, EntityType.DOMAIN, EntityType.SUBDOMAIN}:
            host = _normalise_host(value)
        if host and host not in hosts:
            hosts.append(host)
    return hosts


# ════════════════════════════════════════════════════════════════════════
# Scope matching
# ════════════════════════════════════════════════════════════════════════

def _ip_in_cidrs(ip_str: str, cidrs: list[str]) -> bool:
    addr = _as_ip(ip_str)
    if addr is None or not cidrs:
        return False
    for raw in cidrs:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if addr in network:
            return True
    return False


def _normalise_asn(value: Any) -> str:
    text = str(value or "").strip().upper()
    if not text:
        return ""
    match = re.fullmatch(r"(?:AS)?(\d+)", text)
    return f"AS{match.group(1)}" if match else ""


def asn_in_scope(asn: str, scope: Optional[ScopeConfig]) -> bool:
    """True when ``scope`` allows ``asn`` (or sets no ``allow_asns`` allowlist)."""
    if scope is None or not scope.allow_asns:
        return True
    normalised = _normalise_asn(asn)
    if not normalised:
        return False
    allowed = {_normalise_asn(entry) for entry in scope.allow_asns}
    return normalised in allowed


def url_denied(url_or_path: str, scope: Optional[ScopeConfig]) -> bool:
    """True when ``url_or_path`` matches any ``scope.deny_urls`` rule."""
    if scope is None or not scope.deny_urls:
        return False
    raw = str(url_or_path or "").strip()
    if not raw:
        return False
    try:
        parsed = urlsplit(raw if ("://" in raw or raw.startswith("/")) else f"http://{raw}")
    except ValueError:
        parsed = urlsplit("")
    path_and_q = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    for raw_rule in scope.deny_urls:
        rule = str(raw_rule or "").strip()
        if not rule:
            continue
        if rule.startswith("re:"):
            pattern = rule[3:]
            try:
                if re.search(pattern, raw) or re.search(pattern, path_and_q):
                    return True
            except re.error:
                continue
        elif rule.startswith("^") or rule.endswith("$"):
            try:
                if re.search(rule, raw) or re.search(rule, path_and_q):
                    return True
            except re.error:
                continue
        elif "://" in rule:
            if raw.lower().startswith(rule.lower()):
                return True
        else:
            norm_rule = rule if rule.startswith("/") else f"/{rule}"
            if path_and_q.startswith(norm_rule) or raw.startswith(rule):
                return True
            if any(ch in rule for ch in ("*", "+", "?", "[", "(", "|", "\\")):
                try:
                    if re.search(rule, raw) or re.search(rule, path_and_q):
                        return True
                except re.error:
                    continue
    return False


def _extract_urls(capability: ToolCapability, params: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    values: dict[str, Any] = params if isinstance(params, dict) else {}
    for name, spec in capability.parameters.items():
        if name not in values or values[name] is None:
            continue
        is_url_param = (
            (spec.format or "").strip().lower() == "url"
            or name.strip().lower() in _URL_PARAM_NAMES
        )
        raw_values = values[name] if isinstance(values[name], (list, tuple)) else [values[name]]
        for raw_value in raw_values:
            if isinstance(raw_value, bool) or raw_value is None:
                continue
            text = str(raw_value).strip()
            if not text:
                continue
            if (is_url_param or "://" in text) and text not in urls:
                urls.append(text)
    return urls


def _host_denied(host: str, scope: ScopeConfig) -> bool:
    normalised = _normalise_host(host)
    if not normalised:
        return False
    if _as_ip(normalised) is not None and _ip_in_cidrs(normalised, scope.deny_cidrs):
        return True
    for entry in scope.deny_domains:
        denied = _normalise_domain_entry(entry)
        if not denied:
            continue
        if _as_ip(denied) is not None:
            if normalised == denied:
                return True
        elif _host_matches_domain(normalised, denied):
            return True
    return False


def _host_allowed(host: str, scope: ScopeConfig) -> bool:
    """Allow-list check (allow_domains / allow_ips / allow_cidrs) for one host."""
    normalised = _normalise_host(host)
    if not normalised:
        return False
    if _as_ip(normalised) is not None:
        allow_ips = {str(entry).strip().lower() for entry in scope.allow_ips if str(entry).strip()}
        return normalised in allow_ips or _ip_in_cidrs(normalised, scope.allow_cidrs)
    allow_domains = [entry for entry in
                     (_normalise_domain_entry(item) for item in scope.allow_domains) if entry]
    return any(_host_matches_domain(normalised, domain) for domain in allow_domains)


def host_in_scope(host: str, scope: ScopeConfig) -> bool:
    """True when ``host`` passes deny lists, private-IP blocking and allow lists."""
    normalised = _normalise_host(host)
    if not normalised:
        return False
    if _host_denied(normalised, scope):
        return False
    has_host_allowlist = bool(scope.allow_domains or scope.allow_ips or scope.allow_cidrs)
    if _as_ip(normalised) is not None:
        if scope.block_private_addresses and not is_public_ip(normalised):
            return False
        if has_host_allowlist:
            return _host_allowed(normalised, scope)
        return True
    if has_host_allowlist:
        return _host_allowed(normalised, scope)
    return True


def url_in_scope(
    url_or_host: str,
    scope: Optional[ScopeConfig],
    *,
    enforce_allowlist: bool = False,
) -> tuple[bool, str]:
    """Check one URL or host against ``scope`` (deny always wins; optional allowlist)."""
    if scope is None:
        return True, "no scope restrictions"
    if url_denied(url_or_host, scope):
        return False, f"URL {url_or_host!r} is deny-listed by scope"
    host = _normalise_host(url_or_host)
    if not host:
        return False, f"invalid host in {url_or_host!r}"
    if _host_denied(host, scope):
        return False, f"host {host!r} is deny-listed by scope"
    if scope.block_private_addresses and _as_ip(host) is not None and not is_public_ip(host):
        return False, f"non-public IP {host!r} blocked by scope"
    if enforce_allowlist and (scope.allow_domains or scope.allow_ips or scope.allow_cidrs):
        if not _host_allowed(host, scope):
            return False, f"host {host!r} is outside scope allow_domains/allow_ips/allow_cidrs"
    return True, "in scope"


# ════════════════════════════════════════════════════════════════════════
# Capability gate
# ════════════════════════════════════════════════════════════════════════

def _deny(
    error_code: ErrorCode,
    reason: str,
    *,
    rule_reason_code: str = "POLICY_DENIED",
    roe_id: str = "",
    roe_signer_key_id: str = "",
    roe_trust_status: str = "",
) -> PolicyDecision:
    return PolicyDecision(
        allowed=False,
        error_code=error_code,
        reason=reason,
        rule_reason_code=rule_reason_code,
        roe_id=roe_id,
        roe_signer_key_id=roe_signer_key_id,
        roe_trust_status=roe_trust_status,
    )


def _target_entity_groups(
    capability: ToolCapability, params: dict[str, Any]
) -> list[list[tuple[str, set[EntityType]]]]:
    """Entity-allowlist candidates grouped per target parameter value.

    Each host-ish parameter value yields alternative representations (raw and
    normalised host) so an allow-list entry may use either form. When the
    capability has no host-ish parameter, every scalar value forms one group.
    """
    groups: list[list[tuple[str, set[EntityType]]]] = []
    values: dict[str, Any] = params if isinstance(params, dict) else {}
    for name, spec in capability.parameters.items():
        if name not in values or values[name] is None:
            continue
        fmt = (spec.format or "").strip().lower()
        hostish = (
            fmt in _HOST_FORMATS
            or fmt in _FLEX_TARGET_FORMATS
            or name.strip().lower() in _HOST_PARAM_NAMES
        )
        if not hostish:
            continue
        raw_values = values[name] if isinstance(values[name], (list, tuple)) else [values[name]]
        for raw_value in raw_values:
            text = str(raw_value).strip()
            if not text:
                continue
            alternatives: list[tuple[str, set[EntityType]]] = []
            raw_types = _param_entity_types(name, spec)
            try:
                raw_types.add(infer_value_type(text))
            except (ValueError, TypeError):
                pass
            alternatives.append((text, raw_types))
            host = _normalise_host(text)
            if host and host != text.lower():
                host_types: set[EntityType] = set()
                try:
                    host_types.add(infer_value_type(host))
                except (ValueError, TypeError):
                    pass
                alternatives.append((host, host_types))
            groups.append(alternatives)
    if groups:
        return groups
    fallback = _entity_values(capability, params)
    return [fallback] if fallback else []


def _is_local_media_forensics(capability: ToolCapability, params: dict[str, Any]) -> bool:
    """True when ``media_forensics`` or ``doc_metadata`` inspects a local file offline."""
    if capability.tool_id not in {"media_forensics", "doc_metadata"} or not isinstance(params, dict):
        return False
    has_local = bool(str(params.get("file_path") or "").strip())
    has_remote = bool(str(params.get("url") or params.get("target") or "").strip())
    return has_local and not has_remote


def _check_scope_core(
    capability: ToolCapability,
    params: dict[str, Any],
    scope: ScopeConfig,
    *,
    allow_authorized_tools: bool | None = None,
    allow_intrusive: bool | None = None,
    roe_id: str = "",
    roe_signer_key_id: str = "",
    roe_trust_status: str = "",
) -> PolicyDecision:
    mode = capability.execution_mode

    # 1. Intrusive capabilities: explicit opt-in only, checked before anything else.
    intrusive_enabled = scope.allow_intrusive if allow_intrusive is None else bool(allow_intrusive)
    if mode == ExecutionMode.INTRUSIVE_BLOCKED and not intrusive_enabled:
        return _deny(
            ErrorCode.INTRUSIVE_BLOCKED,
            f"{capability.tool_id}: intrusive capabilities are blocked by policy",
            rule_reason_code="INTRUSIVE_BLOCKED",
            roe_id=roe_id,
            roe_signer_key_id=roe_signer_key_id,
            roe_trust_status=roe_trust_status,
        )

    # 2. Authorized tooling (offline cracking etc.): explicit opt-in.
    authorized = (
        scope.allow_authorized_tools
        if allow_authorized_tools is None
        else bool(allow_authorized_tools)
    )
    if capability.authorization_required and not authorized:
        return _deny(
            ErrorCode.AUTHORIZATION_REQUIRED,
            f"{capability.tool_id}: explicit authorization is required "
            f"(allow_authorized_tools is disabled)",
            rule_reason_code="AUTHORIZATION_REQUIRED",
            roe_id=roe_id,
            roe_signer_key_id=roe_signer_key_id,
            roe_trust_status=roe_trust_status,
        )

    # 3. Operational profile & active reconnaissance gate.
    effective_touches_target = (
        bool(capability.touches_target) and not _is_local_media_forensics(capability, params)
    )
    active_allowed = (
        scope.profile != OperationalProfile.PASSIVE
        and (scope.allow_active_recon or scope.profile == OperationalProfile.DEEP)
    )
    if mode == ExecutionMode.ACTIVE_RECON and not active_allowed:
        return _deny(
            ErrorCode.SCOPE_BLOCKED,
            f"{capability.tool_id}: active reconnaissance is disabled by scope/profile",
            rule_reason_code="ACTIVE_RECON_DISABLED",
            roe_id=roe_id,
            roe_signer_key_id=roe_signer_key_id,
            roe_trust_status=roe_trust_status,
        )
    if scope.profile == OperationalProfile.PASSIVE and effective_touches_target:
        return _deny(
            ErrorCode.SCOPE_BLOCKED,
            f"{capability.tool_id}: direct target-touching traffic is disabled in PASSIVE profile",
            rule_reason_code="PASSIVE_PROFILE_BLOCKS_TARGET",
            roe_id=roe_id,
            roe_signer_key_id=roe_signer_key_id,
            roe_trust_status=roe_trust_status,
        )

    targets = extract_targets(capability, params)
    entity_values = _entity_values(capability, params)
    url_values = _extract_urls(capability, params)

    # 4. Deny lists always win, in every execution mode and profile.
    for url_value in url_values:
        if url_denied(url_value, scope):
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: URL {url_value!r} is deny-listed",
                rule_reason_code="DENY_URL_MATCHED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
    for host in [*targets, *_entity_hosts(entity_values)]:
        if _host_denied(host, scope):
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: target host {host!r} is deny-listed",
                rule_reason_code="DENY_HOST_MATCHED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
    for value, types in entity_values:
        for entry in scope.deny_entities:
            if _entity_entry_matches(entry, value, types):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: entity {value!r} is deny-listed",
                    rule_reason_code="DENY_ENTITY_MATCHED",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )

    # 4b. Explicit ASN allowlist applies across passive + active lookups on ASNs.
    asn_candidates: list[str] = []
    if isinstance(params, dict) and params.get("asn") not in (None, ""):
        asn_candidates.append(str(params["asn"]).strip())
    for value, types in entity_values:
        if EntityType.ASN in types:
            asn_candidates.append(value)
    if scope.allow_asns and asn_candidates:
        for candidate_asn in asn_candidates:
            norm_asn = _normalise_asn(candidate_asn)
            if not norm_asn or not asn_in_scope(norm_asn, scope):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: ASN {candidate_asn!r} is outside allow_asns",
                    rule_reason_code="ASN_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )

    # 5. Literal private / loopback / link-local / metadata IP targets.
    if scope.block_private_addresses:
        for host in targets:
            if _as_ip(host) is not None and not is_public_ip(host):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target {host!r} is a non-public IP address",
                    rule_reason_code="NON_PUBLIC_IP_BLOCKED",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )

    # 5b. Active web/network scanning requires an explicit scope boundary and
    # must never pivot onto third-party platform/CDN/avatar hosts unless allowlisted.
    is_scoped_active_tool = (
        capability.tool_id.lower() in SCOPED_ACTIVE_TOOLS
        or (
            mode == ExecutionMode.ACTIVE_RECON
            and effective_touches_target
            and capability.impact_level != ImpactLevel.CREDENTIAL_AUDIT
        )
    )
    if is_scoped_active_tool:
        if not has_explicit_scope_boundary(scope, roe_id=roe_id):
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: active web/network scanning requires an explicit scope boundary "
                f"(allow_domains, allow_ips, allow_cidrs, allow_entities, or signed RoE)",
                rule_reason_code="ACTIVE_SCOPE_BOUNDARY_REQUIRED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        for host in targets:
            if is_third_party_platform_host(host) and not host_explicitly_allowlisted(
                host, scope, urls=url_values
            ):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target host {host!r} is a protected third-party "
                    f"platform/CDN host and is not explicitly allowlisted",
                    rule_reason_code="THIRD_PARTY_PLATFORM_BLOCKED",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )

    # 6. Host allow-list for active recon, direct target-touching probes, and passive
    # host/IP collectors whenever an explicit domain/IP/CIDR allowlist is configured.
    requires_target_allowlist = (
        effective_touches_target
        or (
            mode == ExecutionMode.ACTIVE_RECON
            and capability.impact_level != ImpactLevel.CREDENTIAL_AUDIT
        )
    )
    has_network_allowlist = bool(scope.allow_domains or scope.allow_ips or scope.allow_cidrs)
    is_org_or_repo_target = (
        capability.tool_id in {"cloud_buckets", "repo_secrets"}
        and bool(entity_values)
        and any(
            EntityType.ORGANIZATION in types or EntityType.REPOSITORY in types
            for _v, types in entity_values
        )
    )
    roe_tag = f", roe_id={roe_id!r}" if roe_id else ""
    if has_network_allowlist and targets and not (is_org_or_repo_target and not targets):
        for host in targets:
            is_ip = _as_ip(host) is not None
            if is_ip and not (scope.allow_ips or scope.allow_cidrs):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target IP {host!r} is outside allow_ips/allow_cidrs "
                    f"(domain-only scope; allow_domains={scope.allow_domains}, "
                    f"allow_ips={scope.allow_ips}, allow_cidrs={scope.allow_cidrs}{roe_tag})",
                    rule_reason_code="TARGET_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )
            if not is_ip and not scope.allow_domains:
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target host {host!r} is outside allow_domains "
                    f"(IP/CIDR-only scope; allow_domains={scope.allow_domains}, "
                    f"allow_ips={scope.allow_ips}, allow_cidrs={scope.allow_cidrs}{roe_tag})",
                    rule_reason_code="TARGET_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )
            if not _host_allowed(host, scope):
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target host {host!r} is outside "
                    f"allow_domains={scope.allow_domains}, allow_ips={scope.allow_ips}, "
                    f"allow_cidrs={scope.allow_cidrs}{roe_tag}",
                    rule_reason_code="TARGET_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )
    if requires_target_allowlist and (has_network_allowlist or scope.allow_asns):
        if has_network_allowlist and not (is_org_or_repo_target and not targets):
            if not targets:
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: target-touching capability requires an in-scope host target "
                    f"(allow_domains={scope.allow_domains}, allow_ips={scope.allow_ips}, "
                    f"allow_cidrs={scope.allow_cidrs}{roe_tag})",
                    rule_reason_code="TARGET_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )
        elif scope.allow_asns and not asn_candidates:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: target-touching capability requires an allowlisted host/IP/CIDR or matching ASN",
                rule_reason_code="ASN_OUTSIDE_ALLOWLIST",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )

    # 7. Entity allow-list for active recon and target-touching capabilities.
    if requires_target_allowlist and scope.allow_entities:
        groups = _target_entity_groups(capability, params)
        if not groups:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: active reconnaissance requires an in-scope entity target",
                rule_reason_code="ENTITY_OUTSIDE_ALLOWLIST",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        for alternatives in groups:
            matched = any(
                _entity_entry_matches(entry, value, types)
                for value, types in alternatives
                for entry in scope.allow_entities
            )
            if not matched:
                return _deny(
                    ErrorCode.SCOPE_BLOCKED,
                    f"{capability.tool_id}: entity target {alternatives[0][0]!r} is "
                    f"outside allow_entities",
                    rule_reason_code="ENTITY_OUTSIDE_ALLOWLIST",
                    roe_id=roe_id,
                    roe_signer_key_id=roe_signer_key_id,
                    roe_trust_status=roe_trust_status,
                )

    return PolicyDecision(
        allowed=True,
        reason=f"{capability.tool_id}: allowed by scope policy",
        rule_reason_code="ALLOWED",
        roe_id=roe_id,
        roe_signer_key_id=roe_signer_key_id,
        roe_trust_status=roe_trust_status,
    )


def check_capability(
    capability: ToolCapability,
    params: dict[str, Any],
    scope: ScopeConfig,
    *,
    allow_authorized_tools: bool | None = None,
    allow_intrusive: bool | None = None,
    now_utc: Optional[datetime] = None,
    trusted_pubkeys: Optional[Any] = None,
    resolved_domain_ips: Optional[Iterable[str]] = None,
) -> PolicyDecision:
    """Deterministic pre-spawn gate for one capability invocation."""
    roe_id = ""
    roe_signer_key_id = ""
    roe_trust_status = ""
    roe_scope: Optional[ScopeConfig] = None

    if scope.require_signed_roe and scope.roe is None:
        return _deny(
            ErrorCode.SCOPE_BLOCKED,
            f"{capability.tool_id}: signed RoE envelope required but none provided",
            rule_reason_code="ROE_REQUIRED_MISSING",
        )

    if scope.roe is not None:
        from hub.security.roe import is_within_roe_window, verify_roe

        roe = scope.roe
        roe_id = roe.roe_id
        combined_pins: list[Any] = []
        if trusted_pubkeys is not None:
            if isinstance(trusted_pubkeys, (list, tuple, set)):
                combined_pins.extend(list(trusted_pubkeys))
            else:
                combined_pins.append(trusted_pubkeys)
        combined_pins.extend(scope.trusted_roe_pubkeys)

        ver = verify_roe(roe, trusted_pubkeys=combined_pins or None, allow_widen_env=False)
        roe_signer_key_id = ver.signer_key_id or roe.signer_key_id
        roe_trust_status = ver.trust_status
        if ver.trust_status == "invalid":
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: invalid RoE signature ({ver.reason})",
                rule_reason_code="ROE_INVALID_SIGNATURE",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        if ver.trust_status != "verified_trusted":
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: untrusted RoE signer ({ver.reason})",
                rule_reason_code="ROE_UNTRUSTED_SIGNER",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )

        in_window, window_reason = is_within_roe_window(roe, now_utc=now_utc)
        if not in_window:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: {window_reason}",
                rule_reason_code="ROE_OUTSIDE_WINDOW",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )

        effective_touches_target = (
            bool(capability.touches_target) and not _is_local_media_forensics(capability, params)
        )
        if _PROFILE_RANK[scope.profile] > _PROFILE_RANK[roe.profile_cap]:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: requested profile {scope.profile.value!r} exceeds RoE cap {roe.profile_cap.value!r}",
                rule_reason_code="ROE_PROFILE_CAP_EXCEEDED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        if roe.profile_cap == OperationalProfile.PASSIVE and effective_touches_target:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: RoE profile_cap=passive forbids target contact",
                rule_reason_code="ROE_PROFILE_CAP_EXCEEDED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        if roe.profile_cap == OperationalProfile.STANDARD and capability.execution_mode == ExecutionMode.ACTIVE_RECON:
            return _deny(
                ErrorCode.SCOPE_BLOCKED,
                f"{capability.tool_id}: RoE profile_cap=standard forbids ACTIVE_RECON",
                rule_reason_code="ROE_PROFILE_CAP_EXCEEDED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        if capability.execution_mode == ExecutionMode.INTRUSIVE_BLOCKED and not roe.allow_intrusive:
            return _deny(
                ErrorCode.INTRUSIVE_BLOCKED,
                f"{capability.tool_id}: RoE forbids INTRUSIVE_BLOCKED capabilities",
                rule_reason_code="ROE_INTRUSIVE_BLOCKED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )
        if capability.authorization_required and not roe.allow_authorized_tools:
            return _deny(
                ErrorCode.AUTHORIZATION_REQUIRED,
                f"{capability.tool_id}: RoE forbids authorization_required capabilities",
                rule_reason_code="ROE_AUTHORIZATION_REQUIRED",
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
            )

        roe_scope = ScopeConfig(
            profile=roe.profile_cap,
            allow_domains=list(roe.allow_domains),
            deny_domains=list(roe.deny_domains),
            allow_ips=list(roe.allow_ips),
            allow_cidrs=list(roe.allow_cidrs),
            deny_cidrs=list(roe.deny_cidrs),
            allow_asns=list(roe.allow_asns),
            deny_urls=list(roe.deny_urls),
            allow_entities=list(roe.allow_entities),
            deny_entities=list(roe.deny_entities),
            allow_active_recon=(roe.profile_cap == OperationalProfile.DEEP),
            allow_authorized_tools=roe.allow_authorized_tools,
            allow_intrusive=roe.allow_intrusive,
            block_private_addresses=scope.block_private_addresses,
        )

    verified_resolved_ips: list[str] = []
    if resolved_domain_ips:
        for candidate_ip in resolved_domain_ips:
            norm_ip = _normalise_host(candidate_ip)
            if not norm_ip or _as_ip(norm_ip) is None or not is_public_ip(norm_ip):
                continue
            if _ip_in_cidrs(norm_ip, scope.deny_cidrs) or _host_denied(norm_ip, scope):
                continue
            if roe_scope is not None and (
                _ip_in_cidrs(norm_ip, roe_scope.deny_cidrs)
                or _host_denied(norm_ip, roe_scope)
            ):
                continue
            if norm_ip not in verified_resolved_ips:
                verified_resolved_ips.append(norm_ip)

    effective_outer_scope = scope
    if (
        verified_resolved_ips
        and scope.allow_domains
        and not scope.allow_ips
        and not scope.allow_cidrs
    ):
        effective_outer_scope = scope.model_copy(
            update={"allow_ips": sorted(verified_resolved_ips)}
        )

    if (
        roe_scope is not None
        and verified_resolved_ips
        and roe_scope.allow_domains
        and not roe_scope.allow_ips
        and not roe_scope.allow_cidrs
    ):
        roe_scope = roe_scope.model_copy(
            update={"allow_ips": sorted(verified_resolved_ips)}
        )

    outer_decision = _check_scope_core(
        capability,
        params,
        effective_outer_scope,
        allow_authorized_tools=allow_authorized_tools,
        allow_intrusive=allow_intrusive,
        roe_id=roe_id,
        roe_signer_key_id=roe_signer_key_id,
        roe_trust_status=roe_trust_status,
    )
    if not outer_decision.allowed or roe_scope is None:
        return outer_decision

    inner_decision = _check_scope_core(
        capability,
        params,
        roe_scope,
        allow_authorized_tools=roe_scope.allow_authorized_tools,
        allow_intrusive=roe_scope.allow_intrusive,
        roe_id=roe_id,
        roe_signer_key_id=roe_signer_key_id,
        roe_trust_status=roe_trust_status,
    )
    if not inner_decision.allowed:
        return _deny(
            inner_decision.error_code or ErrorCode.SCOPE_BLOCKED,
            inner_decision.reason,
            rule_reason_code="ROE_SCOPE_BLOCKED",
            roe_id=roe_id,
            roe_signer_key_id=roe_signer_key_id,
            roe_trust_status=roe_trust_status,
        )
    return inner_decision


def build_policy_audit_event(
    investigation_id: str,
    capability: ToolCapability,
    params: dict[str, Any],
    scope: ScopeConfig,
    decision: PolicyDecision,
    *,
    entity_id: str = "",
    seq: int = 1,
    prev_hash: str = GENESIS_HASH,
    timestamp_utc: Optional[str] = None,
) -> PolicyAuditEvent:
    """Construct a PII-free hash-chained :class:`PolicyAuditEvent` pre-spawn."""
    stamp = timestamp_utc or utc_now()
    safe_params = params if isinstance(params, dict) else {}
    params_sha = hashlib.sha256(canonical_json_bytes(safe_params)).hexdigest()
    target_payload = {
        "targets": extract_targets(capability, safe_params),
        "urls": _extract_urls(capability, safe_params),
        "entity_values": sorted(val for val, _types in _entity_values(capability, safe_params)),
    }
    targets_sha = hashlib.sha256(canonical_json_bytes(target_payload)).hexdigest()
    event_id = short_id(
        "pae",
        investigation_id,
        capability.tool_id,
        entity_id,
        str(seq),
        stamp,
        params_sha[:12],
    )
    event = PolicyAuditEvent(
        seq=seq,
        event_id=event_id,
        investigation_id=investigation_id,
        timestamp_utc=stamp,
        tool_id=capability.tool_id,
        entity_id=entity_id,
        execution_mode=capability.execution_mode.value,
        impact_level=capability.impact_level.value,
        profile=scope.profile.value,
        allowed=bool(decision.allowed),
        error_code=decision.error_code.value if decision.error_code else None,
        rule_reason_code=decision.rule_reason_code or ("ALLOWED" if decision.allowed else "POLICY_DENIED"),
        params_sha256=params_sha,
        targets_sha256=targets_sha,
        roe_id=decision.roe_id or (scope.roe.roe_id if scope.roe else ""),
        roe_signer_key_id=decision.roe_signer_key_id,
        roe_trust_status=decision.roe_trust_status,
        prev_hash=prev_hash,
        entry_hash="",
    )
    computed_hash = chain_hash(prev_hash, event.hashable_payload())
    return event.model_copy(update={"entry_hash": computed_hash})
