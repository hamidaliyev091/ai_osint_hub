"""Stage 3 v2.2.0 tests: Red Team toolchain validation/expansion & OSINT depth."""

from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path

from hub.models import (
    EntityType,
    ErrorCode,
    ExecutionMode,
    ExecutionStatus,
    ImpactLevel,
    ScopeConfig,
)
from hub.tools import capabilities, locator
from hub.tools.builtin import dns_lookup as dns_collector
from hub.tools.builtin import reverse_image_search as rev_collector
from hub.tools.builtin import tls_cert as tls_collector
from hub.tools.parsers import (
    dns_lookup as dns_parser,
    ffuf_fuzz as ffuf_parser,
    maigret as maigret_parser,
    nuclei_scan as nuclei_parser,
    reverse_image_search as rev_parser,
    sherlock as sherlock_parser,
    subfinder as subfinder_parser,
    tls_cert as tls_parser,
)
from hub.tools.runtime import RunContext, ToolRuntime


class TestRedTeamParsersAndRegistry:
    def test_36_capabilities_and_operational_classification(self):
        caps = {c.tool_id: c for c in capabilities.all_capabilities()}
        assert len(caps) == 36
        assert caps["amass"].execution_mode == ExecutionMode.PASSIVE
        assert caps["amass"].touches_target is False
        assert caps["subfinder"].execution_mode == ExecutionMode.PASSIVE
        assert caps["nuclei_scan"].execution_mode == ExecutionMode.ACTIVE_RECON
        assert caps["nuclei_scan"].touches_target is True
        assert caps["nuclei_scan"].impact_level == ImpactLevel.ACTIVE_SCAN
        assert caps["ffuf_fuzz"].execution_mode == ExecutionMode.ACTIVE_RECON
        assert caps["reverse_image_search"].execution_mode == ExecutionMode.PASSIVE

    def test_subfinder_nuclei_ffuf_parsers(self):
        sub_out = subfinder_parser.parse(
            json.dumps({"host": "api.example.com", "source": "crtsh", "input": "example.com"})
            + "\n"
            + json.dumps({"host": "cdn.example.com", "source": "alienvault", "input": "example.com"}),
            "example.com",
        )
        assert {e.value for e in sub_out.entities} == {"api.example.com", "cdn.example.com"}
        assert any(r.predicate.value == "SUBDOMAIN_OF" for r in sub_out.relations)

        nuc_out = nuclei_parser.parse(
            json.dumps(
                {
                    "template-id": "exposed-panel",
                    "matched-at": "https://example.com/admin",
                    "matcher-name": "status-200",
                    "info": {
                        "name": "Admin Panel Exposed",
                        "severity": "medium",
                        "classification": {"cve-id": ["CVE-2024-1234"]},
                    },
                }
            ),
            "example.com",
        )
        vuln_entities = [e for e in nuc_out.entities if e.type == EntityType.VULNERABILITY]
        assert len(vuln_entities) == 1
        assert "CVE-2024-1234" in vuln_entities[0].value
        assert vuln_entities[0].attributes["severity"] == "medium"
        assert any(r.predicate.value == "HAS_VULNERABILITY" for r in nuc_out.relations)

        ffuf_out = ffuf_parser.parse(
            json.dumps(
                {
                    "results": [
                        {
                            "input": {"FUZZ": "swagger.json"},
                            "status": 200,
                            "length": 1420,
                            "url": "https://example.com/swagger.json",
                        }
                    ]
                }
            ),
            "https://example.com",
        )
        assert [e.value for e in ffuf_out.entities] == ["https://example.com/swagger.json"]
        assert ffuf_out.entities[0].attributes["status_code"] == 200

    def test_runtime_defaults_wordlist_fuzz_hashcat_and_templates(
        self, tmp_path, monkeypatch
    ):
        spawned_calls: list[list[str]] = []

        class _FakeProc:
            returncode = 0

            async def communicate(self):
                return b"", b""

        async def _fake_spawn(argv, *, cwd, env, flags):
            spawned_calls.append(list(argv))
            return _FakeProc()

        monkeypatch.setattr("hub.tools.runtime._spawn_process", _fake_spawn)
        monkeypatch.setattr(
            locator,
            "resolve_tool",
            lambda tool_id, binary: locator.ResolvedTool(
                tool_id=tool_id, available=True, source="path", argv_prefix=(binary,)
            ),
        )
        tpl_dir = tmp_path / "nuclei-tpl"
        tpl_dir.mkdir()
        monkeypatch.setenv("AI_OSINT_HUB_NUCLEI_TEMPLATES", str(tpl_dir))

        async def _drive():
            rt = ToolRuntime(scratch_root=tmp_path / "scratch")
            try:
                scope = ScopeConfig(
                    allow_domains=["example.com"],
                    allow_active_recon=True,
                    allow_authorized_tools=True,
                )
                ctx = RunContext(
                    investigation_id="inv-test",
                    entity_id="domain:example.com",
                    scope=scope,
                )
                res_gob = await rt.run(
                    capabilities.get_tool("gobuster"),
                    {"url": "https://example.com"},
                    ctx,
                )
                res_ffuf = await rt.run(
                    capabilities.get_tool("ffuf_fuzz"),
                    {"url": "https://example.com"},
                    ctx,
                )
                res_hc = await rt.run(
                    capabilities.get_tool("hashcat"),
                    {"hash": "5d41402abc4b2a76b9719d911017c592"},
                    ctx,
                )
                res_nuc = await rt.run(
                    capabilities.get_tool("nuclei_scan"),
                    {"target": "https://example.com"},
                    ctx,
                )
                return res_gob, res_ffuf, res_hc, res_nuc
            finally:
                await rt.aclose()

        r_gob, r_ffuf, r_hc, r_nuc = asyncio.run(_drive())
        assert r_gob.status == ExecutionStatus.SUCCESS, (r_gob.error_code, r_gob.error_message)
        assert r_ffuf.status == ExecutionStatus.SUCCESS, (r_ffuf.error_code, r_ffuf.error_message)
        assert r_hc.status == ExecutionStatus.SUCCESS, (r_hc.error_code, r_hc.error_message)
        assert r_nuc.status == ExecutionStatus.SUCCESS, (r_nuc.error_code, r_nuc.error_message)

        gob_argv, ffuf_argv, hc_argv, nuc_argv = spawned_calls
        assert "-w" in gob_argv and gob_argv[gob_argv.index("-w") + 1].endswith("common_web.txt")
        assert Path(gob_argv[gob_argv.index("-w") + 1]).is_file()
        assert "-u" in ffuf_argv and ffuf_argv[ffuf_argv.index("-u") + 1].endswith("/FUZZ")
        assert "-w" in ffuf_argv and ffuf_argv[ffuf_argv.index("-w") + 1].endswith("common_web.txt")
        # hashcat received a real file path argument, not raw non-existent path error.
        assert any(arg.endswith("hashes.txt") for arg in hc_argv)
        assert "-t" in nuc_argv and str(tpl_dir) in nuc_argv


class TestOsintDepthUpgrades:
    def test_dns_full_records_collector_and_parser(self, monkeypatch):
        monkeypatch.setattr(
            dns_collector,
            "_resolve_blocking",
            lambda target: [("93.184.216.34", "AF_INET")],
        )

        async def _fake_doh(target, timeout_sec):
            return {
                "MX": ["10 mail.example.com."],
                "TXT": [
                    '"v=spf1 include:_spf.google.com ~all"',
                    '"google-site-verification=abc123token"',
                ],
                "DMARC": ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'],
                "NS": ["ns1.example.com."],
                "SOA": ["ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 86400"],
                "CAA": ['0 issue "letsencrypt.org"'],
                "CNAME": ["edge.example.com."],
                "PTR": ["server.example.com."],
            }

        monkeypatch.setattr(dns_collector, "_query_doh_records", _fake_doh)
        res = asyncio.run(
            dns_collector.collect({"target": "example.com"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert res.exit_code == 0
        parsed = dns_parser.parse(res.stdout, "example.com")
        vals = {e.value for e in parsed.entities}
        assert {
            "93.184.216.34",
            "mail.example.com",
            "ns1.example.com",
            "edge.example.com",
            "server.example.com",
            "Google Workspace / Search Console",
        } <= vals
        dom = next(
            e for e in parsed.entities if e.type == EntityType.DOMAIN and e.value == "example.com"
        )
        assert dom.attributes["dmarc_policy"] == "reject"
        assert "letsencrypt.org" in dom.attributes["caa_records"]
        assert "_spf.google.com" in dom.attributes["spf_includes"]

    def test_tls_self_signed_fallback_marks_verified_false(self, monkeypatch):
        payload = json.dumps(
            {
                "host": "selfsigned.example.com",
                "version": "TLSv1.3",
                "verified": False,
                "verification_error": "self signed certificate",
                "subject": {"commonName": "selfsigned.example.com"},
                "issuer": {"organizationName": "Internal CA"},
                "subjectAltName": [["DNS", "selfsigned.example.com"]],
                "notBefore": "Jan 1 00:00:00 2026 GMT",
                "notAfter": "Jan 1 00:00:00 2027 GMT",
            }
        )
        parsed = tls_parser.parse(payload, "selfsigned.example.com")
        san = next(e for e in parsed.entities if e.type == EntityType.SUBDOMAIN)
        assert san.value == "selfsigned.example.com"
        assert san.attributes["tls_verified"] is False
        assert san.metadata["verified"] is False

        # Verify collector catches SSLCertVerificationError cleanly and falls back.
        class _FakeTlsSock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def getpeercert(self, binary_form=False):
                return b"DER_BYTES" if binary_form else {}

            def version(self):
                return "TLSv1.3"

        class _FakeRawSock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FailVerifyCtx:
            check_hostname = False
            verify_mode = ssl.CERT_REQUIRED

            def wrap_socket(self, sock, server_hostname=None):
                raise ssl.SSLCertVerificationError("self-signed")

        class _NoVerifyCtx:
            check_hostname = True
            verify_mode = ssl.CERT_REQUIRED

            def wrap_socket(self, sock, server_hostname=None):
                return _FakeTlsSock()

        monkeypatch.setattr(tls_collector.ssl, "create_default_context", lambda: _FailVerifyCtx())
        monkeypatch.setattr(tls_collector.ssl, "SSLContext", lambda proto: _NoVerifyCtx())
        monkeypatch.setattr(
            tls_collector.socket, "create_connection", lambda addr, timeout=15: _FakeRawSock()
        )
        monkeypatch.setattr(
            tls_collector,
            "_decode_der_cert",
            lambda der: {
                "subject": {"commonName": "selfsigned.example.com"},
                "issuer": {"organizationName": "Internal Lab"},
                "subjectAltName": [["DNS", "selfsigned.example.com"]],
                "notBefore": "2026-01-01",
                "notAfter": "2027-01-01",
            },
        )
        monkeypatch.setattr(tls_collector, "assert_safe_host", lambda host: (True, "public"))
        out = asyncio.run(
            tls_collector.collect({"target": "selfsigned.example.com"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert out.exit_code == 0
        loaded = json.loads(out.stdout)
        assert loaded["verified"] is False
        assert loaded["subjectAltName"] == [["DNS", "selfsigned.example.com"]]

    def test_sherlock_and_maigret_query_and_subpath_matching(self):
        sh_out = sherlock_parser.parse(
            "\n".join(
                [
                    "[+] Forum: https://forum.example.org/profile.php?id=alice",
                    "[+] Community: https://reddit.com/u/alice/overview",
                    "[+] BadAbout: https://site.com/about",
                    "[+] BadMembers: https://site.com/members",
                    "[+] BadLogin: https://site.com/login",
                ]
            ),
            "alice",
        )
        sh_urls = {e.value for e in sh_out.entities if e.type == EntityType.SOCIAL_PROFILE}
        assert sh_urls == {
            "https://forum.example.org/profile.php?id=alice",
            "https://reddit.com/u/alice/overview",
        }

        mg_json = json.dumps(
            {
                "ForumQ": {"status": {"is_claimed": True}, "url_user": "https://forum.example.org/users?user=alice"},
                "SubPath": {"status": {"is_claimed": True}, "url_user": "https://example.net/u/alice/posts"},
                "GenericAbout": {"status": {"is_claimed": True}, "url_user": "https://youtube.com/about"},
                "GenericLogin": {"status": {"is_claimed": True}, "url_user": "https://example.com/login"},
            }
        )
        mg_out = maigret_parser.parse(mg_json, "alice")
        mg_urls = {e.value for e in mg_out.entities if e.type == EntityType.SOCIAL_PROFILE}
        assert mg_urls == {
            "https://forum.example.org/users?user=alice",
            "https://example.net/u/alice/posts",
        }

    def test_reverse_image_search_consent_and_lead_caps(self):
        denied = asyncio.run(
            rev_collector.collect(
                {"url": "https://example.com/avatar.png", "allow_external_upload": False},
                timeout_sec=5,
                scope=ScopeConfig(),
            )
        )
        assert denied.error_code == ErrorCode.AUTHORIZATION_REQUIRED

        parsed = rev_parser.parse(
            json.dumps(
                {
                    "provider": "serpapi",
                    "source_hash": "abc123" * 8,
                    "matches": [
                        {
                            "url": "https://github.com/alice",
                            "title": "Alice on GitHub",
                            "score": 0.92,
                        }
                    ],
                }
            ),
            "https://example.com/avatar.png",
        )
        assert all(e.direct is False and e.confidence <= 0.45 for e in parsed.entities)
        assert all(r.direct is False and r.confidence <= 0.45 for r in parsed.relations)
