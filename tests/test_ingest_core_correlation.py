"""Tests for CPE 2.2->2.3 normalizer, NIST SP 800-115 scope gate, and 3-tier dedup/correlation."""

from __future__ import annotations

import json

from hub.ingest.dedup import compute_finding_fingerprint
from hub.ingest.models import (
    Confidence,
    Engagement,
    FindingStatus,
    QuarantineReason,
    ScannerKind,
    ScopeRule,
    ScopeRuleType,
    ScopeTargetKind,
    Severity,
)
from hub.ingest.normalize import (
    cpe22_to_23,
    normalize_hostname,
    normalize_ip,
    normalize_url_origin_and_path,
    parse_host_port,
)
from hub.ingest.pipeline import IngestionPipeline
from hub.ingest.scope import ScopeGate
from hub.ingest.store import EngagementStore


# ════════════════════════════════════════════════════════════════════════
# 1. Normalization Tests
# ════════════════════════════════════════════════════════════════════════


class TestNormalization:
    def test_cpe22_to_23_and_canonicalization(self):
        assert cpe22_to_23("cpe:/a:openbsd:openssh:8.9p1") == "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
        assert cpe22_to_23("cpe:2.3:a:FileGator:FileGator:7.14.0:*:*:*:*:*:*:*") == "cpe:2.3:a:filegator:filegator:7.14.0:*:*:*:*:*:*:*"
        assert cpe22_to_23("invalid") is None

    def test_host_ip_and_bracketed_ipv6_parsing(self):
        assert normalize_hostname("SERVER-01.Example.COM.") == "server-01.example.com"
        assert normalize_ip("2600:3c01:0000:0000:f03c:91ff:fe18:bb2f") == "2600:3c01::f03c:91ff:fe18:bb2f"
        assert parse_host_port("[2600:3c01::f03c:91ff:fe18:bb2f]:443") == (
            "2600:3c01::f03c:91ff:fe18:bb2f",
            443,
        )
        assert normalize_url_origin_and_path("HTTPS://APP.Example.COM:443/Admin?ts=123#frag") == "https://app.example.com/Admin"


# ════════════════════════════════════════════════════════════════════════
# 2. NIST SP 800-115 Default-Deny Scope Gate
# ════════════════════════════════════════════════════════════════════════


class TestScopeGate:
    def test_cidr_does_not_authorize_ancillary_hostnames(self):
        gate = ScopeGate([
            ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.CIDR, value="203.0.113.0/24")
        ])
        assert gate.evaluate_target("203.0.113.10", ip="203.0.113.10").allowed
        assert not gate.is_hostname_permitted("observer.example")
        assert not gate.is_url_permitted("https://observer.example/")
        assert gate.is_url_permitted("http://203.0.113.10/")

    def test_exclude_overrides_allow_and_default_deny(self):
        rules = [
            ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.CIDR, value="10.0.0.0/24"),
            ScopeRule(rule_type=ScopeRuleType.EXCLUDE, target_kind=ScopeTargetKind.IP, value="10.0.0.50"),
            ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.DOMAIN, value="example.com"),
            ScopeRule(rule_type=ScopeRuleType.EXCLUDE, target_kind=ScopeTargetKind.DOMAIN, value="payments.example.com"),
        ]
        gate = ScopeGate(rules)

        assert gate.evaluate_target("10.0.0.10", ip="10.0.0.10").allowed is True
        d_excl = gate.evaluate_target("10.0.0.50", ip="10.0.0.50")
        assert d_excl.allowed is False
        assert d_excl.reason == QuarantineReason.EXPLICIT_EXCLUDE

        assert gate.evaluate_target("api.example.com", hostnames=["api.example.com"]).allowed is True
        d_dom_excl = gate.evaluate_target("checkout.payments.example.com", hostnames=["checkout.payments.example.com"])
        assert d_dom_excl.allowed is False
        assert d_dom_excl.reason == QuarantineReason.EXPLICIT_EXCLUDE

        d_other = gate.evaluate_target("198.51.100.7", ip="198.51.100.7")
        assert d_other.allowed is False
        assert d_other.reason == QuarantineReason.NOT_IN_ALLOWLIST

    def test_bbot_distance_and_nuclei_redirect_escape_quarantined(self):
        gate = ScopeGate([
            ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.DOMAIN, value="example.com"),
        ])
        d_bbot = gate.evaluate_target(
            "cdn.thirdparty.net",
            scanner=ScannerKind.BBOT,
            hostnames=["cdn.thirdparty.net"],
            scope_distance=1,
        )
        assert d_bbot.allowed is False
        assert d_bbot.reason == QuarantineReason.BBOT_SCOPE_DISTANCE_GT_0

        d_nuc = gate.evaluate_target(
            "https://sso.outsider.io/login",
            scanner=ScannerKind.NUCLEI,
            input_host="app.example.com",
            matched_url="https://sso.outsider.io/login",
        )
        assert d_nuc.allowed is False
        assert d_nuc.reason == QuarantineReason.NUCLEI_REDIRECT_ESCAPE


# ════════════════════════════════════════════════════════════════════════
# 3. Three-Tier Dedup, Truncation-Safe Diffing, and Cross-Tool Correlation
# ════════════════════════════════════════════════════════════════════════


class TestThreeTierDedupAndCorrelation:
    def _make_store_and_eng(self, tmp_path):
        store = EngagementStore(tmp_path / "ledger.sqlite3")
        eng = store.create_engagement(
            Engagement(id="eng-1", client_name="Acme Corp", roe_reference="SOW-2026-01")
        )
        store.replace_scope_rules(
            eng.id,
            [
                ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.IP, value="192.0.2.10"),
                ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.DOMAIN, value="example.com"),
            ],
        )
        return store, eng

    def test_tier1_idempotency_and_tier2_volatile_timestamp_dedup(self, tmp_path):
        store, eng = self._make_store_and_eng(tmp_path)
        try:
            pipe = IngestionPipeline(store)
            ev1 = {
                "template-id": "exposed-admin",
                "matcher-name": "status-200",
                "host": "https://app.example.com",
                "matched-at": "https://app.example.com/admin?v=1",
                "ip": "192.0.2.10",
                "timestamp": "2026-12-01T00:00:00Z",
                "info": {"name": "Admin Exposed", "severity": "medium"},
            }
            ev2_changed_ts = dict(ev1, timestamp="2026-12-08T12:00:00Z", **{"matched-at": "https://app.example.com/admin?v=2"})
            ev3_diff_matcher = dict(ev1, **{"matcher-name": "denied", "timestamp": "2026-12-08T12:05:00Z"})

            r1 = pipe.ingest_bytes(eng.id, (json.dumps(ev1) + "\n").encode())
            assert r1.idempotent_duplicate is False
            assert r1.in_scope_findings == 1

            # Tier 1: exact same file bytes -> immediate duplicate detection
            r1_dup = pipe.ingest_bytes(eng.id, (json.dumps(ev1) + "\n").encode())
            assert r1_dup.idempotent_duplicate is True

            # Tier 2: volatile timestamp/querystring changes -> zero duplicate findings
            r2 = pipe.ingest_bytes(eng.id, (json.dumps(ev2_changed_ts) + "\n").encode())
            assert r2.idempotent_duplicate is False
            assert r2.diff.new_findings == 0
            assert r2.diff.refreshed_findings == 1
            assert len(store.list_findings(eng.id)) == 1

            # Multi-matcher separation: different matcher-name creates distinct finding
            r3 = pipe.ingest_bytes(eng.id, (json.dumps(ev3_diff_matcher) + "\n").encode())
            assert r3.diff.new_findings == 1
            assert len(store.list_findings(eng.id)) == 2

            # Fingerprint helper itself strictly omits volatile fields
            fp_a = compute_finding_fingerprint(ScannerKind.NUCLEI, "192.0.2.10", matched_url="https://app.example.com/admin?a=1", template_id="t", matcher_name="m1")
            fp_b = compute_finding_fingerprint(ScannerKind.NUCLEI, "192.0.2.10", matched_url="https://app.example.com/admin?b=2", template_id="t", matcher_name="m1")
            assert fp_a == fp_b
        finally:
            store.close()

    def test_truncation_safe_mitigation_and_reopen_lifecycle(self, tmp_path):
        store, eng = self._make_store_and_eng(tmp_path)
        try:
            pipe = IngestionPipeline(store)
            nmap_open = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98">
  <host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" method="table" conf="3"/></port>
      <port protocol="tcp" portid="8080"><state state="open" reason="syn-ack"/><service name="http-proxy" method="table" conf="3"/></port>
    </ports>
  </host>
</nmaprun>"""
            pipe.ingest_bytes(eng.id, nmap_open)
            assert len(store.list_services(eng.id)) == 2

            # Truncated scan missing 8080 MUST NOT mark 8080 mitigated
            nmap_trunc = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98">
  <host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port></ports>
  </host>
  <host><status state="up" reason="syn-ack"/><address addr="192.0.2.99" """
            r_trunc = pipe.ingest_bytes(eng.id, nmap_trunc)
            assert r_trunc.scan_run.truncated is True
            assert r_trunc.diff.mitigated_services == 0
            svcs_after_trunc = {s.port: s.status for s in store.list_services(eng.id)}
            assert svcs_after_trunc[8080] == FindingStatus.OPEN

            # Complete scan (truncated=False) missing 8080 marks 8080 MITIGATED
            nmap_closed = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98">
  <host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port></ports>
  </host>
</nmaprun>"""
            r_closed = pipe.ingest_bytes(eng.id, nmap_closed)
            assert r_closed.scan_run.truncated is False
            assert r_closed.diff.mitigated_services == 1
            svcs_after_close = {s.port: s.status for s in store.list_services(eng.id)}
            assert svcs_after_close[8080] == FindingStatus.MITIGATED

            # Rescan showing 8080 open again transitions MITIGATED -> REOPENED
            nmap_reopen = nmap_open.replace(b'version="7.98"', b'version="7.99"')
            r_reopen = pipe.ingest_bytes(eng.id, nmap_reopen)
            assert r_reopen.diff.reopened_services == 1
            assert {s.port: s.status for s in store.list_services(eng.id)}[8080] == FindingStatus.REOPENED
        finally:
            store.close()

    def test_tier3_lossless_cross_tool_correlation_and_manual_override(self, tmp_path):
        store, eng = self._make_store_and_eng(tmp_path)
        try:
            pipe = IngestionPipeline(store)

            # 1. Nmap vulners passive CVE alert on 192.0.2.10:22
            nmap_vulners = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98">
  <host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="APP.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service>
        <script id="vulners" output="CVE-2023-38408">
          <table key="cpe:/a:openbsd:openssh:8.9p1">
            <table>
              <elem key="id">CVE-2023-38408</elem>
              <elem key="cvss">9.8</elem>
              <elem key="is_exploit">false</elem>
            </table>
          </table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>"""
            pipe.ingest_bytes(eng.id, nmap_vulners)
            issues_1 = store.list_correlated_issues(eng.id)
            assert len(issues_1) == 1
            assert issues_1[0].effective_confidence == Confidence.LOW

            # 2. Nuclei active CVE verification on app.example.com:22 joins SAME CorrelatedIssue & elevates CONFIRMED
            nuclei_cve = json.dumps({
                "template-id": "CVE-2023-38408",
                "matcher-name": "ssh-agent-rce",
                "host": "app.example.com",
                "port": "22",
                "ip": "192.0.2.10",
                "matched-at": "app.example.com:22",
                "info": {
                    "name": "OpenSSH Forwarded Agent RCE",
                    "severity": "critical",
                    "classification": {"cve-id": ["CVE-2023-38408"], "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"},
                },
            }).encode() + b"\n"
            pipe.ingest_bytes(eng.id, nuclei_cve)

            # Case-normalized canonical asset merges Nmap + Nuclei onto 1 Asset
            assets = store.list_assets(eng.id)
            assert len(assets) == 1
            assert "app.example.com" in assets[0].hostnames

            # Lossless: BOTH findings preserved under 1 CorrelatedIssue with CONFIRMED confidence
            findings = store.list_findings(eng.id)
            assert len(findings) == 2
            issues_2 = store.list_correlated_issues(eng.id)
            assert len(issues_2) == 1
            assert issues_2[0].effective_confidence == Confidence.CONFIRMED
            assert issues_2[0].effective_severity == Severity.CRITICAL
            assert set(issues_2[0].finding_ids) == {f.id for f in findings}

            # Manual override persists across re-runs
            overridden = store.override_correlated_issue(
                eng.id,
                issues_2[0].id,
                effective_severity=Severity.HIGH,
                effective_confidence=Confidence.HIGH,
            )
            assert overridden is not None and overridden.manual_override is True
            assert overridden.effective_severity == Severity.HIGH

            # Quarantine check on out-of-scope BBOT file
            bbot_mix = (
                json.dumps({"type": "DNS_NAME", "data": "sub.example.com", "host": "sub.example.com", "scope_distance": 0}) + "\n"
                + json.dumps({"type": "DNS_NAME", "data": "affiliate.other.org", "host": "affiliate.other.org", "scope_distance": 1}) + "\n"
            ).encode()
            r_bbot = pipe.ingest_bytes(eng.id, bbot_mix)
            assert r_bbot.quarantined_out_of_scope == 1
            assert store.list_out_of_scope(eng.id)[0].reason == QuarantineReason.BBOT_SCOPE_DISTANCE_GT_0
        finally:
            store.close()


def test_scope_idna_domains_and_prefixes_share_one_identity():
    import pytest

    for a, b in (("bücher.example", "xn--bcher-kva.example"), ("xn--bcher-kva.example", "bücher.example")):
        gate = ScopeGate([
            ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.DOMAIN, value="*." + a),
            ScopeRule(rule_type=ScopeRuleType.EXCLUDE, target_kind=ScopeTargetKind.DOMAIN, value="skip." + b),
            ScopeRule(rule_type=ScopeRuleType.EXCLUDE, target_kind=ScopeTargetKind.URL_PREFIX,
                      value=f"https://{a}/private"),
        ])
        assert gate.is_hostname_permitted("sub." + b.upper() + ".")
        assert gate.evaluate_target(b).allowed
        assert not gate.evaluate_target("sub.skip." + a).allowed
        assert not gate.is_url_permitted(f"https://{b}/private/x")
        assert gate.is_url_permitted(f"https://{b}/other")
        assert not gate.is_hostname_permitted("xn--." + a)
    with pytest.raises(ValueError):
        ScopeGate([ScopeRule(rule_type=ScopeRuleType.EXCLUDE, target_kind=ScopeTargetKind.DOMAIN,
                             value="a" * 64 + ".example")])


def test_idna2008_strict_scope_keeps_eszett_and_ss_separate():
    from hub.ingest.normalize import scope_hostname
    from hub.models import ScopeConfig
    from hub.security.policy import host_in_scope

    assert scope_hostname("straße.de") == "xn--strae-oqa.de"
    assert scope_hostname("strasse.de") == "strasse.de"
    assert scope_hostname("straße.de") != scope_hostname("strasse.de")

    gate = ScopeGate([
        ScopeRule(rule_type=ScopeRuleType.ALLOW, target_kind=ScopeTargetKind.DOMAIN, value="strasse.de"),
    ])
    assert gate.is_hostname_permitted("strasse.de") is True
    assert gate.is_hostname_permitted("straße.de") is False
    assert gate.is_hostname_permitted("xn--strae-oqa.de") is False
    assert gate.evaluate_target("straße.de").allowed is False

    scope = ScopeConfig(allow_domains=["strasse.de"])
    assert host_in_scope("strasse.de", scope) is True
    assert host_in_scope("straße.de", scope) is False
    assert host_in_scope("xn--strae-oqa.de", scope) is False
