"""NIST SP 800-115 default-deny scope enforcement and quarantine classification."""

from __future__ import annotations

import ipaddress
from typing import Iterable, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from hub.ingest.models import (
    QuarantineReason,
    ScannerKind,
    ScopeRule,
    ScopeRuleType,
    ScopeTargetKind,
)
from hub.ingest.normalize import normalize_ip, parse_host_port, scope_hostname
from hub.models import RoEEnvelope, ScopeConfig
from hub.security.policy import is_third_party_platform_host

__all__ = [
    "ScopeDecision",
    "ScopeGate",
    "scope_rules_from_roe_envelope",
    "scope_rules_from_scope_config",
]

# Non-public / infrastructure address ranges blocked by default when
# ``block_private_addresses=True``. Note: documentation test-net prefixes
# (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are intentionally NOT forced
# into EXCLUDE so explicit allowlists for synthetic fixtures remain testable.
_PRIVATE_BLOCK_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)
_PRIVATE_HOSTNAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})


class ScopeDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reason: Optional[QuarantineReason] = None
    raw_target: str
    scope_distance: Optional[int] = None
    detail: str = ""


def _normalize_url_prefix(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" not in text:
        return text.lower()
    try:
        parsed = urlsplit(text)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "http").lower()
    host = scope_hostname(parsed.hostname or "")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    path = parsed.path or "/"
    return f"{scheme}://{netloc}{path}"


def _url_matches_prefix(candidate_url: str, prefix: str) -> bool:
    if not candidate_url or not prefix:
        return False
    if "://" not in candidate_url or "://" not in prefix:
        return candidate_url.lower().startswith(prefix.lower())
    try:
        cand = urlsplit(_normalize_url_prefix(candidate_url))
        pref = urlsplit(_normalize_url_prefix(prefix))
    except ValueError:
        return False
    if not cand.hostname or not pref.hostname or cand.scheme != pref.scheme or cand.netloc != pref.netloc:
        return False
    pref_path = pref.path or "/"
    cand_path = cand.path or "/"
    if pref_path == "/":
        return True
    if cand_path == pref_path:
        return True
    if pref_path.endswith("/"):
        return cand_path.startswith(pref_path)
    return cand_path.startswith(pref_path + "/")


class ScopeGate:
    """Default-deny scope evaluator where EXCLUDE always overrides ALLOW."""

    def __init__(
        self,
        rules: Iterable[ScopeRule],
        *,
        block_private_addresses: bool = False,
        block_third_party_hosts: bool = False,
    ) -> None:
        self._rules: list[ScopeRule] = list(rules)
        self._block_private_addresses = bool(block_private_addresses)
        self._block_third_party_hosts = bool(block_third_party_hosts)
        self._allow_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._exclude_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._allow_ips: set[str] = set()
        self._exclude_ips: set[str] = set()
        self._allow_domains: set[str] = set()
        self._exclude_domains: set[str] = set()
        self._allow_url_prefixes: list[str] = []
        self._exclude_url_prefixes: list[str] = []

        if self._block_private_addresses:
            for cidr in _PRIVATE_BLOCK_CIDRS:
                self._exclude_cidrs.append(ipaddress.ip_network(cidr, strict=False))

        for rule in self._rules:
            val = rule.value.strip()
            if not val:
                continue
            is_allow = rule.rule_type == ScopeRuleType.ALLOW
            if rule.target_kind == ScopeTargetKind.CIDR:
                try:
                    net = ipaddress.ip_network(val, strict=False)
                except ValueError:
                    continue
                (self._allow_cidrs if is_allow else self._exclude_cidrs).append(net)
            elif rule.target_kind == ScopeTargetKind.IP:
                norm_ip = normalize_ip(val)
                if norm_ip is not None:
                    (self._allow_ips if is_allow else self._exclude_ips).add(norm_ip)
            elif rule.target_kind == ScopeTargetKind.DOMAIN:
                dom = scope_hostname(val.removeprefix("*."))
                if not dom:
                    raise ValueError("Invalid domain in scope rule")
                (self._allow_domains if is_allow else self._exclude_domains).add(dom)
            elif rule.target_kind == ScopeTargetKind.URL_PREFIX:
                pref = _normalize_url_prefix(val)
                if not pref:
                    raise ValueError("Invalid URL in scope rule")
                (self._allow_url_prefixes if is_allow else self._exclude_url_prefixes).append(pref)

    @property
    def compiled_rules(self) -> list[ScopeRule]:
        """Return a copy of the ScopeRules used to build this gate."""
        return list(self._rules)

    @classmethod
    def from_roe_envelope(
        cls,
        roe: RoEEnvelope,
        *,
        engagement_id: str = "",
        block_private_addresses: bool = True,
        block_third_party_hosts: bool = True,
        extra_deny_domains: Iterable[str] = (),
        extra_deny_cidrs: Iterable[str] = (),
        extra_deny_urls: Iterable[str] = (),
        extra_deny_entities: Iterable[str] = (),
    ) -> "ScopeGate":
        """Compile a default-deny ``ScopeGate`` directly from a signed ``RoEEnvelope``."""
        rules = scope_rules_from_roe_envelope(
            engagement_id,
            roe,
            extra_deny_domains=extra_deny_domains,
            extra_deny_cidrs=extra_deny_cidrs,
            extra_deny_urls=extra_deny_urls,
            extra_deny_entities=extra_deny_entities,
        )
        return cls(
            rules,
            block_private_addresses=block_private_addresses,
            block_third_party_hosts=block_third_party_hosts,
        )

    @classmethod
    def from_scope_config(
        cls,
        scope: ScopeConfig,
        *,
        engagement_id: str = "",
        block_third_party_hosts: bool = True,
    ) -> "ScopeGate":
        """Compile a default-deny ``ScopeGate`` from ``ScopeConfig`` (preferring attached RoE)."""
        if scope.roe is not None:
            return cls.from_roe_envelope(
                scope.roe,
                engagement_id=engagement_id,
                block_private_addresses=scope.block_private_addresses,
                block_third_party_hosts=block_third_party_hosts,
                extra_deny_domains=scope.deny_domains,
                extra_deny_cidrs=scope.deny_cidrs,
                extra_deny_urls=scope.deny_urls,
                extra_deny_entities=scope.deny_entities,
            )
        rules = scope_rules_from_scope_config(engagement_id, scope)
        return cls(
            rules,
            block_private_addresses=scope.block_private_addresses,
            block_third_party_hosts=block_third_party_hosts,
        )

    def _ip_in_list(
        self,
        ip_str: str,
        ips: set[str],
        cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    ) -> bool:
        if ip_str in ips:
            return True
        if not cidrs:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in cidrs)

    def _domain_in_set(self, host: str, domains: set[str]) -> bool:
        if not host or not domains:
            return False
        return any(host == d or host.endswith("." + d) for d in domains)

    def is_hostname_permitted(self, hostname: str) -> bool:
        """Require an explicit domain allow rule before promoting a hostname."""
        dom = scope_hostname(hostname)
        if not dom or normalize_ip(dom) is not None:
            return False
        if self._is_excluded(ips=[], domains=[dom], urls=[]):
            return False
        return self._domain_in_set(dom, self._allow_domains)

    def is_url_permitted(self, url: str) -> bool:
        """Return True iff the URL and its authority host pass ScopeGate exclusions & allowlists."""
        text = (url or "").strip()
        if not text:
            return False
        try:
            parsed = urlsplit(text)
        except ValueError:
            return False
        uhost = scope_hostname(parsed.hostname or "")
        if not uhost or not _normalize_url_prefix(text):
            return False
        ip = normalize_ip(uhost)
        if ip is not None:
            if self._is_excluded(ips=[ip], domains=[], urls=[text]):
                return False
            return self._is_allowed(ips=[ip], domains=[], urls=[text])
        if self._is_excluded(ips=[], domains=[uhost], urls=[text]):
            return False
        if self._allow_url_prefixes and any(
            _url_matches_prefix(text, pref) for pref in self._allow_url_prefixes
        ):
            return True
        return self.is_hostname_permitted(uhost)

    def _is_excluded(
        self,
        *,
        ips: list[str],
        domains: list[str],
        urls: list[str],
    ) -> Optional[str]:
        for ip_val in ips:
            if self._ip_in_list(ip_val, self._exclude_ips, self._exclude_cidrs):
                return f"ip {ip_val} matched EXCLUDE rule"
        for dom in domains:
            if not dom:
                return "invalid hostname"
            if self._block_private_addresses and dom in _PRIVATE_HOSTNAMES:
                return f"domain {dom} matched private/loopback address block"
            if self._domain_in_set(dom, self._exclude_domains):
                return f"domain {dom} matched EXCLUDE rule"
            if (
                self._block_third_party_hosts
                and is_third_party_platform_host(dom)
                and not self._domain_in_set(dom, self._allow_domains)
            ):
                return f"domain {dom} matched third-party platform/CDN/avatar denylist"
        for url in urls:
            for pref in self._exclude_url_prefixes:
                if _url_matches_prefix(url, pref):
                    return f"url {url} matched EXCLUDE prefix {pref}"
        return None

    def _is_allowed(
        self,
        *,
        ips: list[str],
        domains: list[str],
        urls: list[str],
    ) -> bool:
        for ip_val in ips:
            if self._ip_in_list(ip_val, self._allow_ips, self._allow_cidrs):
                return True
        for dom in domains:
            if self._domain_in_set(dom, self._allow_domains):
                return True
        for url in urls:
            for pref in self._allow_url_prefixes:
                if _url_matches_prefix(url, pref):
                    return True
        return False

    def _collect_candidates(
        self,
        *,
        raw_target: str,
        ip: Optional[str],
        hostnames: Iterable[str],
        matched_url: str,
    ) -> tuple[list[str], list[str], list[str]]:
        ips: list[str] = []
        domains: list[str] = []
        urls: list[str] = []

        def _add_host_or_ip(candidate: str) -> None:
            norm_ip = normalize_ip(candidate)
            if norm_ip is not None:
                if norm_ip not in ips:
                    ips.append(norm_ip)
                return
            dom = scope_hostname(candidate)
            if dom not in domains:
                domains.append(dom)

        if ip:
            _add_host_or_ip(ip)
        for hn in hostnames:
            if hn:
                _add_host_or_ip(hn)

        for text in (raw_target, matched_url):
            cleaned = (text or "").strip()
            if not cleaned:
                continue
            if "://" in cleaned:
                if cleaned not in urls:
                    urls.append(cleaned)
                try:
                    parsed = urlsplit(cleaned)
                    if not _normalize_url_prefix(cleaned):
                        domains.append("")
                    else:
                        _add_host_or_ip(parsed.hostname or "")
                except ValueError:
                    domains.append("")
            else:
                host_part, _ = parse_host_port(cleaned)
                if host_part:
                    _add_host_or_ip(host_part)

        return ips, domains, urls

    def evaluate_target(
        self,
        raw_target: str,
        *,
        scanner: ScannerKind = ScannerKind.NMAP,
        ip: Optional[str] = None,
        hostnames: Iterable[str] = (),
        input_host: str = "",
        matched_url: str = "",
        scope_distance: Optional[int] = None,
    ) -> ScopeDecision:
        """Evaluate a parsed asset/service/finding under default-deny NIST SP 800-115 policy."""
        # 1. Check primary target identity against explicit EXCLUDE rules
        primary_ips, primary_domains, primary_urls = self._collect_candidates(
            raw_target=input_host or raw_target,
            ip=ip,
            hostnames=hostnames,
            matched_url="",
        )
        excl = self._is_excluded(ips=primary_ips, domains=primary_domains, urls=primary_urls)
        if excl:
            return ScopeDecision(
                allowed=False,
                reason=QuarantineReason.EXPLICIT_EXCLUDE,
                raw_target=raw_target,
                scope_distance=scope_distance,
                detail=excl,
            )

        # 2. Check BBOT scope_distance > 0 (affiliate / distance-1+ leakage)
        if scanner == ScannerKind.BBOT and scope_distance is not None and scope_distance > 0:
            return ScopeDecision(
                allowed=False,
                reason=QuarantineReason.BBOT_SCOPE_DISTANCE_GT_0,
                raw_target=raw_target,
                scope_distance=scope_distance,
                detail=f"BBOT scope_distance={scope_distance} exceeds strictly in-scope distance 0",
            )

        # 3. Check Nuclei HTTP redirect escape (matched-at diverges from input host)
        if scanner == ScannerKind.NUCLEI and matched_url:
            dest_ips, dest_domains, dest_urls = self._collect_candidates(
                raw_target=matched_url,
                ip=None,
                hostnames=(),
                matched_url=matched_url,
            )
            in_host_norm = scope_hostname(input_host)
            dest_host = dest_ips[0] if dest_ips else (dest_domains[0] if dest_domains else "")
            if in_host_norm and dest_host and dest_host != in_host_norm:
                dest_excl = self._is_excluded(ips=dest_ips, domains=dest_domains, urls=dest_urls)
                dest_allow = self._is_allowed(ips=dest_ips, domains=dest_domains, urls=dest_urls)
                if dest_excl or not dest_allow:
                    return ScopeDecision(
                        allowed=False,
                        reason=QuarantineReason.NUCLEI_REDIRECT_ESCAPE,
                        raw_target=raw_target,
                        scope_distance=scope_distance,
                        detail=f"Nuclei matched_at host '{dest_host}' escaped input host '{in_host_norm}'",
                    )

        # 4. Evaluate full target candidates against EXCLUDE then ALLOW
        all_ips, all_domains, all_urls = self._collect_candidates(
            raw_target=raw_target,
            ip=ip,
            hostnames=hostnames,
            matched_url=matched_url,
        )
        excl_full = self._is_excluded(ips=all_ips, domains=all_domains, urls=all_urls)
        if excl_full:
            return ScopeDecision(
                allowed=False,
                reason=QuarantineReason.EXPLICIT_EXCLUDE,
                raw_target=raw_target,
                scope_distance=scope_distance,
                detail=excl_full,
            )

        if self._is_allowed(ips=all_ips, domains=all_domains, urls=all_urls):
            return ScopeDecision(
                allowed=True,
                reason=None,
                raw_target=raw_target,
                scope_distance=scope_distance,
            )

        return ScopeDecision(
            allowed=False,
            reason=QuarantineReason.NOT_IN_ALLOWLIST,
            raw_target=raw_target,
            scope_distance=scope_distance,
            detail="Target matched no ALLOW ScopeRule (default-deny)",
        )


def _build_scope_rules(
    engagement_id: str,
    *,
    allow_domains: Iterable[str] = (),
    deny_domains: Iterable[str] = (),
    allow_ips: Iterable[str] = (),
    allow_cidrs: Iterable[str] = (),
    deny_cidrs: Iterable[str] = (),
    deny_urls: Iterable[str] = (),
    allow_entities: Iterable[str] = (),
    deny_entities: Iterable[str] = (),
) -> list[ScopeRule]:
    rules: list[ScopeRule] = []
    seen: set[tuple[str, str, str]] = set()

    def _push(rule_type: ScopeRuleType, kind: ScopeTargetKind, raw_val: str) -> None:
        text = str(raw_val or "").strip()
        if not text:
            return
        if kind == ScopeTargetKind.DOMAIN and text.startswith("*."):
            text = text[2:].strip()
        if not text:
            return
        dedupe = (rule_type.value, kind.value, text.lower())
        if dedupe in seen:
            return
        seen.add(dedupe)
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=rule_type,
                target_kind=kind,
                value=text,
            )
        )

    for dom in allow_domains:
        _push(ScopeRuleType.ALLOW, ScopeTargetKind.DOMAIN, dom)
    for dom in deny_domains:
        _push(ScopeRuleType.EXCLUDE, ScopeTargetKind.DOMAIN, dom)
    for ip_val in allow_ips:
        _push(ScopeRuleType.ALLOW, ScopeTargetKind.IP, ip_val)
    for cidr in allow_cidrs:
        _push(ScopeRuleType.ALLOW, ScopeTargetKind.CIDR, cidr)
    for cidr in deny_cidrs:
        _push(ScopeRuleType.EXCLUDE, ScopeTargetKind.CIDR, cidr)
    for url_pref in deny_urls:
        _push(ScopeRuleType.EXCLUDE, ScopeTargetKind.URL_PREFIX, url_pref)

    for entries, rtype in ((allow_entities, ScopeRuleType.ALLOW), (deny_entities, ScopeRuleType.EXCLUDE)):
        for entry in entries:
            raw = str(entry or "").strip()
            if not raw or "@" in raw:
                continue
            prefix, sep, rest = raw.partition(":")
            if sep and prefix.strip().lower() in {"ip", "domain", "subdomain", "url"}:
                p = prefix.strip().lower()
                val = rest.strip()
                if p == "ip":
                    _push(rtype, ScopeTargetKind.IP, val)
                elif p == "url":
                    _push(rtype, ScopeTargetKind.URL_PREFIX, val)
                else:
                    _push(rtype, ScopeTargetKind.DOMAIN, val)
            elif normalize_ip(raw) is not None:
                _push(rtype, ScopeTargetKind.IP, raw)
            elif "://" in raw:
                _push(rtype, ScopeTargetKind.URL_PREFIX, raw)
            elif scope_hostname(raw):
                _push(rtype, ScopeTargetKind.DOMAIN, raw)

    return rules


def scope_rules_from_roe_envelope(
    engagement_id: str,
    roe: RoEEnvelope,
    *,
    extra_deny_domains: Iterable[str] = (),
    extra_deny_cidrs: Iterable[str] = (),
    extra_deny_urls: Iterable[str] = (),
    extra_deny_entities: Iterable[str] = (),
) -> list[ScopeRule]:
    """Translate ``RoEEnvelope`` (plus optional extra deny rules) into canonical ``ScopeRule`` rows."""
    return _build_scope_rules(
        engagement_id,
        allow_domains=roe.allow_domains,
        deny_domains=[*roe.deny_domains, *extra_deny_domains],
        allow_ips=roe.allow_ips,
        allow_cidrs=roe.allow_cidrs,
        deny_cidrs=[*roe.deny_cidrs, *extra_deny_cidrs],
        deny_urls=[*roe.deny_urls, *extra_deny_urls],
        allow_entities=roe.allow_entities,
        deny_entities=[*roe.deny_entities, *extra_deny_entities],
    )


def scope_rules_from_scope_config(engagement_id: str, scope: ScopeConfig) -> list[ScopeRule]:
    """Translate ``hub.models.ScopeConfig`` into canonical ``ScopeRule`` rows."""
    if scope.roe is not None:
        return scope_rules_from_roe_envelope(
            engagement_id,
            scope.roe,
            extra_deny_domains=scope.deny_domains,
            extra_deny_cidrs=scope.deny_cidrs,
            extra_deny_urls=scope.deny_urls,
            extra_deny_entities=scope.deny_entities,
        )
    return _build_scope_rules(
        engagement_id,
        allow_domains=scope.allow_domains,
        deny_domains=scope.deny_domains,
        allow_ips=scope.allow_ips,
        allow_cidrs=scope.allow_cidrs,
        deny_cidrs=scope.deny_cidrs,
        deny_urls=scope.deny_urls,
        allow_entities=scope.allow_entities,
        deny_entities=scope.deny_entities,
    )
