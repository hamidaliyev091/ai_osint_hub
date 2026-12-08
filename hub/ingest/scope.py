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
from hub.ingest.normalize import normalize_hostname, normalize_ip, parse_host_port
from hub.models import ScopeConfig

__all__ = [
    "ScopeDecision",
    "ScopeGate",
    "scope_rules_from_scope_config",
]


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
        return text.lower()
    scheme = (parsed.scheme or "http").lower()
    host = normalize_hostname(parsed.hostname or "")
    if not host:
        return text.lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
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
    if cand.scheme != pref.scheme or cand.netloc != pref.netloc:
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

    def __init__(self, rules: Iterable[ScopeRule]) -> None:
        self._allow_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._exclude_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._allow_ips: set[str] = set()
        self._exclude_ips: set[str] = set()
        self._allow_domains: set[str] = set()
        self._exclude_domains: set[str] = set()
        self._allow_url_prefixes: list[str] = []
        self._exclude_url_prefixes: list[str] = []

        for rule in rules:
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
                dom = normalize_hostname(val)
                if dom:
                    (self._allow_domains if is_allow else self._exclude_domains).add(dom)
            elif rule.target_kind == ScopeTargetKind.URL_PREFIX:
                pref = _normalize_url_prefix(val)
                if pref:
                    (self._allow_url_prefixes if is_allow else self._exclude_url_prefixes).append(pref)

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
            if self._domain_in_set(dom, self._exclude_domains):
                return f"domain {dom} matched EXCLUDE rule"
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
            dom = normalize_hostname(candidate)
            if dom and dom not in domains:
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
                    if parsed.hostname:
                        _add_host_or_ip(parsed.hostname)
                except ValueError:
                    pass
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
            in_host_norm = normalize_hostname(input_host)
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


def scope_rules_from_scope_config(engagement_id: str, scope: ScopeConfig) -> list[ScopeRule]:
    """Translate ``hub.models.ScopeConfig`` into canonical ``ScopeRule`` rows."""
    rules: list[ScopeRule] = []
    for dom in scope.allow_domains:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.ALLOW,
                target_kind=ScopeTargetKind.DOMAIN,
                value=dom,
            )
        )
    for dom in scope.deny_domains:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.EXCLUDE,
                target_kind=ScopeTargetKind.DOMAIN,
                value=dom,
            )
        )
    for ip_val in scope.allow_ips:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.ALLOW,
                target_kind=ScopeTargetKind.IP,
                value=ip_val,
            )
        )
    for cidr in scope.allow_cidrs:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.ALLOW,
                target_kind=ScopeTargetKind.CIDR,
                value=cidr,
            )
        )
    for cidr in scope.deny_cidrs:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.EXCLUDE,
                target_kind=ScopeTargetKind.CIDR,
                value=cidr,
            )
        )
    for url_pref in scope.deny_urls:
        rules.append(
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=ScopeRuleType.EXCLUDE,
                target_kind=ScopeTargetKind.URL_PREFIX,
                value=url_pref,
            )
        )
    return rules
