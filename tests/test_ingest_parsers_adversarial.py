"""Adversarial security & format-parity tests for hardened streaming parsers and redaction."""

from __future__ import annotations

import io
import json
import tracemalloc

import pytest

from hub.ingest.bbot_parser import parse_bbot_bytes
from hub.ingest.json_stream import JSONDepthError, StreamStats, iter_jsonl_stream
from hub.ingest.models import Confidence, Severity, SniffedFormat
from hub.ingest.nmap_parser import (
    NmapParseError,
    SafeNmapStreamParser,
    XMLSecurityError,
    parse_nmap_bytes,
)
from hub.ingest.nuclei_parser import parse_nuclei_bytes
from hub.ingest.redact import redact_evidence_text, redact_nmap_args
from hub.ingest.sniff import sniff_format


# ════════════════════════════════════════════════════════════════════════
# 1. Content-First Sniffing Tests
# ════════════════════════════════════════════════════════════════════════


class TestContentFirstSniffing:
    def test_nmap_xml_with_bom_and_doctype(self):
        payload = (
            b"\xef\xbb\xbf<?xml version='1.0'?>\n"
            b"<!DOCTYPE nmaprun>\n"
            b"<nmaprun scanner='nmap' version='7.98'></nmaprun>"
        )
        assert sniff_format(payload) == SniffedFormat.NMAP_XML

    def test_rejects_unrelated_xml_and_binary_headers(self):
        rss = b"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title></channel></rss>"
        svg = b"<svg xmlns='http://www.w3.org/2000/svg'><circle r='10'/></svg>"
        elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64
        assert sniff_format(rss) == SniffedFormat.UNKNOWN_XML
        assert sniff_format(svg) == SniffedFormat.UNKNOWN_XML
        assert sniff_format(elf) == SniffedFormat.UNKNOWN

    def test_nuclei_wrn_banner_never_misclassified_as_json_array(self):
        banner_only = b"[WRN] Loading 17 unsigned templates for scan. Use with caution.\n"
        assert sniff_format(banner_only) == SniffedFormat.UNKNOWN

        banner_plus_jsonl = (
            b"[WRN] Loading 17 unsigned templates for scan. Use with caution.\n"
            b"[INF] Using Nuclei Engine 3.7.1\n"
            + json.dumps({"template-id": "cve-test", "matched-at": "https://example.com"}).encode()
            + b"\n"
        )
        assert sniff_format(banner_plus_jsonl) == SniffedFormat.NUCLEI_JSONL

    def test_nuclei_json_array_detection(self):
        arr = json.dumps([{"template-id": "exposed-panel", "matched-at": "https://example.com"}]).encode()
        assert sniff_format(arr) == SniffedFormat.NUCLEI_JSON_ARRAY
        assert sniff_format(b"  [] ") == SniffedFormat.NUCLEI_JSON_ARRAY

    def test_bbot_2x_and_3x_jsonl_disambiguation(self):
        bbot3 = json.dumps({"type": "FINDING", "data_json": {"name": "x"}, "scope_distance": 0}).encode()
        bbot2 = json.dumps({"type": "DNS_NAME", "data": "app.example.com", "resolved_hosts": ["192.0.2.1"]}).encode()
        assert sniff_format(bbot3) == SniffedFormat.BBOT_JSONL
        assert sniff_format(bbot2) == SniffedFormat.BBOT_JSONL


# ════════════════════════════════════════════════════════════════════════
# 2. Nmap XML Security, Truncation Recovery, Omitted <service>, NSE
# ════════════════════════════════════════════════════════════════════════


class TestSafeNmapStreamParser:
    def test_blocks_6mib_quadratic_blowup(self):
        entity_val = "A" * 50_000
        refs = "&big;" * 120
        payload = (
            '<?xml version="1.0"?>'
            f'<!DOCTYPE nmaprun [<!ENTITY big "{entity_val}">]>'
            f'<nmaprun scanner="nmap" version="7.98"><host><hostnames><hostname name="{refs}"/></hostnames></host></nmaprun>'
        ).encode("utf-8")
        assert len(payload) < 100_000
        with pytest.raises(XMLSecurityError):
            parse_nmap_bytes(payload)

    def test_blocks_billion_laughs_and_xxe_and_deep_nesting(self):
        billion_laughs = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE lolz ['
            b'<!ENTITY lol "lol">'
            b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
            b']><nmaprun scanner="nmap" version="7.98"><host><status state="&lol3;"/></host></nmaprun>'
        )
        with pytest.raises(XMLSecurityError):
            parse_nmap_bytes(billion_laughs)

        xxe = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b'<nmaprun scanner="nmap" version="7.98"><host><hostnames><hostname name="&xxe;"/></hostnames></host></nmaprun>'
        )
        with pytest.raises(XMLSecurityError):
            parse_nmap_bytes(xxe)

        deep = (
            b'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">'
            + b"<host>" * 36
            + b"</host>" * 36
            + b"</nmaprun>"
        )
        with pytest.raises(XMLSecurityError):
            parse_nmap_bytes(deep)

    def test_allows_bare_and_legacy_public_system_doctype(self):
        legacy = (
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE nmaprun PUBLIC "-//IDN nmap.org//DTD Nmap XML 1.04//EN" '
            b'"https://svn.nmap.org/nmap/docs/nmap.dtd">\n'
            b'<nmaprun scanner="nmap" version="7.94">'
            b'<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>'
            b'<ports><port protocol="tcp" portid="9999"><state state="open" reason="syn-ack"/></port></ports>'
            b'</host></nmaprun>'
        )
        meta, assets, services, _ = parse_nmap_bytes(legacy)
        assert not meta.truncated
        assert len(assets) == 1
        assert len(services) == 1
        # Nmap 7.94+ omitted <service> defaults to "unknown"
        assert services[0].service_name == "unknown"
        assert services[0].port == 9999

    def test_recovers_completed_hosts_from_truncated_xml(self):
        truncated = (
            b'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">'
            b'<host><status state="up" reason="syn-ack"/><address addr="192.0.2.1" addrtype="ipv4"/>'
            b'<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" method="table" conf="3"/></port></ports></host>'
            b'<host><status state="up" reason="syn-ack"/><address addr="192.0.2.2" addrtype="ipv4"/>'
            b'<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host>'
            b'<host><status state="up" reason="syn-ack"/><address addr="192.0.2.3"'
        )
        meta, assets, services, _ = parse_nmap_bytes(truncated)
        assert meta.truncated is True
        assert [a.ip for a in assets] == ["192.0.2.1", "192.0.2.2"]
        assert len(services) == 2

        with pytest.raises(NmapParseError):
            parse_nmap_bytes(b'<?xml version="1.0"?><nmaprun scanner="nmap"><host><address addr="1.2.3.4"')

    def test_2000_host_o1_memory_streaming(self):
        host_xml = (
            '<host><status state="up" reason="syn-ack"/>'
            '<address addr="10.0.{a}.{b}" addrtype="ipv4"/>'
            '<ports><extraports state="closed" count="999"><extrareasons reason="resets" count="999"/></extraports>'
            '<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>'
            '<service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10">'
            '<cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port></ports></host>'
        )
        body = "".join(host_xml.format(a=i // 250, b=(i % 250) + 1) for i in range(2000))
        xml_bytes = f'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">{body}</nmaprun>'.encode()

        tracemalloc.start()
        try:
            parser = SafeNmapStreamParser()
            hosts_seen = 0
            for _asset, _svcs, _fnds in parser.iter_hosts(io.BytesIO(xml_bytes)):
                hosts_seen += 1
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert hosts_seen == 2000
        assert parser.metadata.parsed_records == 2000
        # Peak traced memory during streaming stays bounded well below the full DOM size
        assert peak_bytes < 4 * 1024 * 1024

    def test_four_structured_nse_extractors_and_extraports(self):
        xml_doc = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap --script-args vulners.apikey=SUPER_SECRET_KEY,creds.snmp=private,smbpassword=Hunter2! -oX - 192.0.2.10" version="7.98">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="dc01.corp.example.com" type="PTR"/></hostnames>
    <ports>
      <extraports state="filtered" count="997">
        <extrareasons reason="no-responses" count="997" proto="tcp" ports="1-21"/>
      </extraports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
        </service>
        <script id="vulners" output="CVE-2023-38408 9.8">
          <table key="cpe:/a:openbsd:openssh:8.9p1">
            <table>
              <elem key="id">CVE-2023-38408</elem>
              <elem key="cvss">9.8</elem>
              <elem key="is_exploit">true</elem>
              <elem key="type">cve</elem>
            </table>
          </table>
        </script>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" tunnel="ssl" method="table" conf="3"/>
        <script id="ssl-cert" output="Subject: dc01.corp.example.com">
          <table key="subject"><elem key="commonName">dc01.corp.example.com</elem></table>
          <table key="issuer"><elem key="commonName">Corp CA</elem></table>
          <table key="validity"><elem key="notBefore">2026-01-01</elem><elem key="notAfter">2027-01-01</elem></table>
          <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">2048</elem></table>
          <table key="extensions"><table><elem key="name">X509v3 Subject Alternative Name</elem><elem key="value">DNS:dc01.corp.example.com, DNS:app.corp.example.com</elem></table></script_ignored_fix/>
          <elem key="sig_algo">sha1WithRSAEncryption</elem>
          <elem key="md5">0123456789abcdef</elem>
          <elem key="sha1">fedcba9876543210</elem>
        </script>
        <script id="http-title" output="Redirect">
          <elem key="title">Corp Portal</elem>
          <elem key="redirect_url">https://dc01.corp.example.com/login</elem>
          <elem key="status">302</elem>
        </script>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Windows Server 2022">
        <elem key="os">Windows Server 2022</elem>
        <elem key="cpe">cpe:/o:microsoft:windows_server_2022:-</elem>
        <elem key="computer">DC01</elem>
        <elem key="fqdn">dc01.corp.example.com</elem>
        <elem key="domain_dns">corp.example.com</elem>
        <elem key="forest_dns">corp.example.com</elem>
        <elem key="workgroup">CORP</elem>
      </script>
    </hostscript>
  </host>
</nmaprun>""".replace(b"</script_ignored_fix/>", b"</table>")

        meta, assets, services, findings = parse_nmap_bytes(xml_doc)
        assert "SUPER_SECRET_KEY" not in meta.redacted_args
        assert "private" not in meta.redacted_args
        assert "Hunter2!" not in meta.redacted_args

        asset = assets[0]
        assert asset.host_metadata["extraports"][0]["count"] == 997
        assert asset.host_metadata["ad"]["domain_dns"] == "corp.example.com"
        assert asset.os_cpe_raw == "cpe:/o:microsoft:windows_server_2022:-"

        https_svc = next(s for s in services if s.port == 443)
        assert https_svc.http_title == "Corp Portal"
        assert https_svc.http_redirect_url == "https://dc01.corp.example.com/login"
        assert https_svc.http_status == 302
        assert https_svc.tls_cert["sig_algorithm"] == "sha1WithRSAEncryption"
        assert https_svc.tls_cert["fingerprints"]["sha1"] == "fedcba9876543210"
        assert "app.corp.example.com" in https_svc.tls_cert["subject"]["SANs"]

        assert len(findings) == 1
        assert findings[0].cve_ids == ["CVE-2023-38408"]
        assert findings[0].passive_only is True
        assert findings[0].confidence == Confidence.MEDIUM.value


# ════════════════════════════════════════════════════════════════════════
# 3. JSON Depth Guard, Nuclei v3, BBOT 2.x/3.0, and Secret Redaction
# ════════════════════════════════════════════════════════════════════════


class TestJsonAndScannerParsers:
    def test_blocks_deeply_nested_json_without_recursion_error(self):
        deep_1000 = ('{"a":' * 1000 + "1" + "}" * 1000).encode()
        with pytest.raises(JSONDepthError):
            parse_nuclei_bytes(deep_1000, fmt=SniffedFormat.NUCLEI_JSONL)

        deep_array = (b"[" + b"[" * 100 + b"{}" + b"]" * 100 + b"]")
        with pytest.raises(JSONDepthError):
            parse_nuclei_bytes(deep_array, fmt=SniffedFormat.NUCLEI_JSON_ARRAY)

    def test_drains_oversized_jsonl_line_cleanly(self):
        oversized = b'{"a":"' + b"X" * 2048 + b'"}\n{"ok":true}\n'
        stats = StreamStats()
        items = list(iter_jsonl_stream(io.BytesIO(oversized), stats, max_line_bytes=256))
        assert items == [{"ok": True}]
        assert stats.oversized_lines_skipped == 1
        assert stats.malformed_lines == 1

    def test_nuclei_jsonl_and_json_array_with_banners_and_zero_warning(self):
        wrn_only = b"[WRN] Loading 17 unsigned templates for scan.\n[INF] Done.\n"
        meta, _, _, findings = parse_nuclei_bytes(wrn_only, fmt=SniffedFormat.NUCLEI_JSONL)
        assert meta.banner_lines_skipped == 2
        assert meta.zero_findings_warning is True
        assert findings == []

        event = {
            "template-id": "exposed-env",
            "matcher-name": "exposed-on-next-update",
            "type": "http",
            "host": "https://app.example.com",
            "matched-at": "https://app.example.com/.env",
            "ip": "192.0.2.10",
            "curl-command": "curl -H 'Authorization: Bearer SECRET_BEARER_TOKEN' https://app.example.com/.env",
            "request": "GET /.env HTTP/1.1\r\nCookie: sid=SECRET_COOKIE_123\r\nX-Api-Key: SECRET_API_KEY\r\n",
            "response": "HTTP/1.1 200 OK\r\nSet-Cookie: auth=SECRET_SET_COOKIE\r\n",
            "info": {
                "name": "Env Exposed",
                "severity": "high",
                "classification": {
                    "cve-id": None,
                    "cwe-id": "CWE-200,CWE-522",
                    "cvss-score": 7.5,
                    "cpe": "cpe:/a:acme:portal:1.0",
                },
            },
        }
        jsonl_bytes = b"[WRN] banner line\n" + json.dumps(event).encode() + b"\n"
        arr_bytes = json.dumps([event]).encode()

        m1, _, _, f1 = parse_nuclei_bytes(jsonl_bytes)
        m2, _, _, f2 = parse_nuclei_bytes(arr_bytes)
        assert m1.banner_lines_skipped == 1
        assert len(f1) == len(f2) == 1
        assert f1[0].matcher_name == "exposed-on-next-update"
        assert f1[0].cwe_ids == ["CWE-200", "CWE-522"]
        for secret in ("SECRET_BEARER_TOKEN", "SECRET_COOKIE_123", "SECRET_API_KEY", "SECRET_SET_COOKIE"):
            assert secret not in f1[0].redacted_curl
            assert secret not in f1[0].redacted_request
            assert secret not in f1[0].redacted_response

    def test_bbot_2x_and_3x_parity_and_omitted_parents(self):
        v2_lines = "\n".join([
            json.dumps({"type": "URL", "id": "URL:1", "data": "https://app.example.com/v2", "host": "app.example.com", "scope_distance": 0}),
            json.dumps({"type": "VHOST", "id": "VHOST:1", "data": {"host": "192.0.2.5", "virtual_host": "v2.example.com"}, "scope_distance": 0}),
            json.dumps({"type": "VULNERABILITY", "id": "VULN:1", "data": {"host": "app.example.com", "severity": "INFORMATIONAL", "description": "Info banner", "url": "https://app.example.com/v2"}, "scope_distance": 0}),
            json.dumps({"type": "VULNERABILITY", "id": "VULN:2", "data": {"host": "app.example.com", "severity": "MODERATE", "description": "Medium issue", "url": "https://app.example.com/v2"}, "scope_distance": 0}),
        ]).encode()
        _, a2, s2, f2 = parse_bbot_bytes(v2_lines)
        assert any("v2.example.com" in a.hostnames for a in a2)
        assert any(s.port == 443 for s in s2)
        assert [f.severity for f in f2] == [Severity.INFO.value, Severity.MEDIUM.value]
        assert all(f.confidence == Confidence.UNKNOWN.value for f in f2)

        v3_lines = "\n".join([
            json.dumps({"type": "OPEN_UDP_PORT", "uuid": "UDP:1", "data": "[2600:3c01::f03c:91ff:fe18:bb2f]:53", "scope_distance": 0, "module_sequence": "omitted_parent->portscan"}),
            json.dumps({"type": "VIRTUAL_HOST", "uuid": "VH:1", "data_json": {"host": "app.example.com", "virtual_host": "v3.example.com"}, "scope_distance": 0}),
            json.dumps({"type": "TECHNOLOGY", "uuid": "TECH:1", "data_json": {"host": "app.example.com", "technology": "openssh", "url": "https://app.example.com", "cpe": "cpe:/a:openbsd:openssh:8.9p1"}, "scope_distance": 0}),
            json.dumps({"type": "FINDING", "uuid": "FND:1", "data_json": {"host": "app.example.com", "port": 443, "severity": "CRITICAL", "confidence": "CONFIRMED", "name": "RCE", "description": "Exploited", "cves": ["CVE-2026-9999"]}, "scope_distance": 0, "discovery_path": ["a", "b"], "parent_chain": ["u1", "u2"]}),
        ]).encode()
        m3, a3, s3, f3 = parse_bbot_bytes(v3_lines)
        assert m3.malformed_lines == 0
        assert any(s.protocol == "udp" and s.port == 53 and s.ip == "2600:3c01::f03c:91ff:fe18:bb2f" for s in s3)
        assert any("cpe:/a:openbsd:openssh:8.9p1" in s.cpe_raw for s in s3)
        assert any("v3.example.com" in a.hostnames for a in a3)
        assert f3[0].severity == Severity.CRITICAL.value
        assert f3[0].confidence == Confidence.CONFIRMED.value
        assert f3[0].bbot_discovery_path == ["a", "b"]

    def test_comprehensive_secret_redaction_patterns(self):
        sample_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw = (
            f"Authorization: Bearer topsecret_bearer_123\n"
            f"Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA==\n"
            f"Cookie: sessionid=cookie_secret_val\n"
            f"Set-Cookie: csrftoken=setcookie_secret_val; HttpOnly\n"
            f"X-Api-Key: xapikey_secret_val\n"
            f"X-Auth-Token: xauthtoken_secret_val\n"
            f"Api-Key: apikey_secret_val\n"
            f"token={sample_jwt}\n"
            f"http://alice:superpass123@proxy.internal:8080\n"
        )
        scrubbed = redact_evidence_text(raw)
        for leak in (
            "topsecret_bearer_123",
            "dXNlcjpwYXNzd29yZA==",
            "cookie_secret_val",
            "setcookie_secret_val",
            "xapikey_secret_val",
            "xauthtoken_secret_val",
            "apikey_secret_val",
            sample_jwt,
            "superpass123",
        ):
            assert leak not in scrubbed

        cmd = 'nmap --script-args "vulners.apikey=KEY123,creds.snmp=comm123,smbhash=aad3b435b51404ee:31d6cfe0d16ae931" -oX - 10.0.0.1'
        scrubbed_cmd = redact_nmap_args(cmd)
        assert "KEY123" not in scrubbed_cmd
        assert "comm123" not in scrubbed_cmd
        assert "aad3b435b51404ee" not in scrubbed_cmd

    def test_lf11_lean_port_vs_service_and_lf15_scope_guardrails(self):
        from hub.models import EntityType, ErrorCode, OperationalProfile, ScopeConfig
        from hub.security import policy
        from hub.tools import capabilities
        from hub.tools.parsers import nmap as live_nmap_parser

        raw_xml = (
            '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">'
            '<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>'
            '<service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu" method="probed" conf="10"/>'
            '</port></ports></host></nmaprun>'
        )
        out = live_nmap_parser.parse(raw_xml, target="192.0.2.10")
        port_ent = next(e for e in out.entities if e.type is EntityType.PORT)
        svc_ent = next(e for e in out.entities if e.type is EntityType.SERVICE)

        assert port_ent.attributes == {"port": 22, "protocol": "tcp", "state": "open"}
        for service_only in ("service_name", "product", "version", "extrainfo", "banner"):
            assert service_only not in port_ent.attributes
            assert service_only not in port_ent.metadata

        assert svc_ent.attributes["service_name"] == "ssh"
        assert svc_ent.attributes["product"] == "OpenSSH"
        assert svc_ent.attributes["version"] == "8.9p1"
        assert svc_ent.attributes["extrainfo"] == "Ubuntu"

        # LF-15 guardrails remain enforced for active nmap and nuclei_scan
        unscoped_deep = ScopeConfig(profile=OperationalProfile.DEEP, allow_active_recon=True)
        for tool_id in ("nmap", "nuclei_scan"):
            dec = policy.check_capability(capabilities.require_tool(tool_id), {"target": "example.com"}, unscoped_deep)
            assert not dec.allowed
            assert dec.error_code == ErrorCode.SCOPE_BLOCKED
            assert dec.rule_reason_code == "ACTIVE_SCOPE_BOUNDARY_REQUIRED"

        cdn_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_active_recon=True,
            allow_entities=["username:alice"],
        )
        for cdn_target in ("https://avatars.githubusercontent.com/u/1?v=4", "https://gravatar.com/avatar/abc"):
            dec = policy.check_capability(capabilities.require_tool("nuclei_scan"), {"target": cdn_target}, cdn_scope)
            assert not dec.allowed
            assert dec.rule_reason_code == "THIRD_PARTY_PLATFORM_BLOCKED"


@pytest.mark.parametrize("as_array", [False, True])
def test_bad_severities_skip_only_the_invalid_events(as_array):
    base = {"template-id": "demo", "matched-at": "https://example.org/"}
    records = [dict(base, info={"severity": v}) for v in (0, 9, [], {}, True, None)]
    raw = json.dumps(records) if as_array else "\n".join(map(json.dumps, records))
    meta, _, _, findings = parse_nuclei_bytes(raw.encode())
    assert meta.malformed_lines == 5 and len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert sum("severity" in warning for warning in meta.warnings) == 1


def test_bbot_bad_resolved_hosts_are_not_iterated():
    events = [{"type": "DNS_NAME", "data": "example.org", "resolved_hosts": v}
              for v in (3, "str", {}, ["valid", 5], None, ["192.0.2.1"])]
    meta, assets, _, _ = parse_bbot_bytes("\n".join(map(json.dumps, events)).encode())
    assert meta.malformed_lines == 4 and len(assets) == 2
    assert assets[-1].ip == "192.0.2.1"
    assert sum("resolved_hosts" in w for w in meta.warnings) == 1
    empty, *_ = parse_bbot_bytes(json.dumps(events[0]).encode())
    assert empty.zero_findings_warning and empty.parsed_records == 0
