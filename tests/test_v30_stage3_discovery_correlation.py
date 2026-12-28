"""Stage 3 v3.0-alpha acceptance tests: high-signal collectors, OPSEC/AIMD runtime & YAML correlation."""

from __future__ import annotations

import asyncio
import io
import json
import time
import zipfile
import zlib
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from hub import cli, credentials, mcp_server, reporting
from hub.correlation import CorrelatedFinding, evaluate_correlation, load_rules
from hub.erkg.ingestion import EvidenceIngestor
from hub.erkg.store import ERKGStore
from hub.investigation.engine import InvestigationEngine
from hub.models import (
    EntityType,
    ErrorCode,
    InvocationSpec,
    OperationalProfile,
    ParameterSpec,
    ScopeConfig,
    ToolCapability,
)
from hub.security import policy
from hub.security.redaction import clear_secrets
from hub.service import InvestigationService
from hub.tools import capabilities, cooldown
from hub.tools.base import EntityCandidate, ParseOutput
from hub.tools.builtin import BuiltinOutput, _http, cloud_buckets, cve_enrich, cti_reputation, doc_metadata, repo_secrets, subdomain_takeover
from hub.tools.parsers import (
    cloud_buckets as cloud_buckets_parser,
    cti_reputation as cti_parser,
    cve_enrich as cve_parser,
    doc_metadata as doc_parser,
    nuclei_scan as nuclei_parser,
    repo_secrets as repo_secrets_parser,
    subdomain_takeover as takeover_parser,
)
from hub.tools.runtime import RunContext, ToolRuntime
from hub.web import create_app
from tests import support


def _mock_client_factory(handler):
    def _factory(*, timeout_sec: int = 30, follow_redirects: bool = False, headers=None, scope=None, proxy_url=None, ua_profile=None):
        ua = _http.resolve_user_agent(scope=scope, ua_profile=ua_profile)
        merged = {"User-Agent": ua, "Accept": "*/*"}
        if headers:
            merged.update(headers)
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=follow_redirects,
            headers=merged,
        )
    return _factory


def _make_sample_pdf(*, author: str, company: str, body_text: str) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    page = writer.pages[0]
    font_dict = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({
            NameObject("/F1"): writer._add_object(font_dict),
        }),
    })
    stream = DecodedStreamObject()
    escaped = body_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream.set_data(f"BT /F1 12 Tf 10 100 Td ({escaped}) Tj ET".encode("latin-1", errors="replace"))
    page[NameObject("/Contents")] = writer._add_object(stream)
    writer.add_metadata({
        "/Author": author,
        "/Creator": "LibreOffice 7.6",
        "/Producer": "UnitTestPDF",
        "/Company": company,
        "/CreationDate": "D:20260115100000Z",
    })
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_pdf_bomb_bytes(uncompressed_bytes: int = 26 * 1024 * 1024) -> bytes:
    raw_blob = b"A" * uncompressed_bytes
    compressed = zlib.compress(raw_blob, level=9)
    # Minimal synthetic PDF containing a valid compressed FlateDecode stream exceeding 25 MiB uncompressed.
    obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    obj2 = b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    obj3 = b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n"
    obj4 = (
        f"4 0 obj\n<< /Filter /FlateDecode /Length {len(compressed)} >>\nstream\n".encode("ascii")
        + compressed
        + b"\nendstream\nendobj\n"
    )
    header = b"%PDF-1.4\n"
    parts = [header, obj1, obj2, obj3, obj4]
    offsets = []
    pos = len(header)
    for part in (obj1, obj2, obj3, obj4):
        offsets.append(pos)
        pos += len(part)
    xref_lines = [b"xref\n0 5\n0000000000 65535 f \n"]
    for off in offsets:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer = f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{pos}\n%%EOF\n".encode("ascii")
    return b"".join(parts + xref_lines + [trailer])


def _make_sample_docx(*, author: str, company: str, doc_text: str, extra_xml: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "docProps/core.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
                f"<dc:creator>{author}</dc:creator>"
                "<dcterms:created>2026-02-01T12:00:00Z</dcterms:created>"
                "</cp:coreProperties>"
            ),
        )
        zf.writestr(
            "docProps/app.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                f"<Company>{company}</Company><Application>Microsoft Word</Application>"
                "</Properties>"
            ),
        )
        body_xml = (
            extra_xml
            or '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
            + doc_text
            + "</w:t></w:r></w:p></w:body></w:document>"
        )
        zf.writestr("word/document.xml", body_xml)
    return buf.getvalue()


def _make_docx_bomb_bytes(uncompressed_bytes: int = 26 * 1024 * 1024) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"X" * uncompressed_bytes)
    return buf.getvalue()


# ════════════════════════════════════════════════════════════════════════
# 1. Registry, Entity Unlocks, and Tool Parameterization
# ════════════════════════════════════════════════════════════════════════

class TestStage3RegistryAndParameterization:
    def test_42_capabilities_distinct_upstreams_and_entity_unlocks(self):
        tools = set(capabilities.list_tools())
        assert len(tools) == 42
        expected_new = {
            "subdomain_takeover", "cloud_buckets", "repo_secrets", "doc_metadata",
            "cve_enrich", "urlscan_lookup", "greynoise_lookup", "abuseipdb_lookup", "otx_lookup",
        }
        assert expected_new <= tools
        origins = [capabilities.require_tool(t).upstream_origin for t in expected_new]
        assert all(origins) and len(set(origins)) == len(expected_new)

        assert capabilities.build_params_for_entity(
            capabilities.require_tool("cloud_buckets"), EntityType.ORGANIZATION, "Acme Corp"
        ) == {"target": "Acme Corp"}
        assert capabilities.build_params_for_entity(
            capabilities.require_tool("repo_secrets"), EntityType.REPOSITORY, "acme/webapp"
        ) == {"target": "acme/webapp"}
        assert capabilities.build_params_for_entity(
            capabilities.require_tool("cve_enrich"), EntityType.VULNERABILITY, "CVE-2024-1234: Demo"
        ) == {"vulnerability": "CVE-2024-1234: Demo"}
        assert capabilities.build_params_for_entity(
            capabilities.require_tool("subdomain_takeover"), EntityType.SUBDOMAIN, "blog.example.com"
        ) == {"subdomain": "blog.example.com"}

    def test_build_argv_parameterized_tools_and_maigret_description(self):
        nmap_custom = capabilities.build_argv(
            capabilities.require_tool("nmap"), {"target": "example.com", "ports": "80,443", "timing": "3"}
        )
        assert "-p" in nmap_custom and "80,443" in nmap_custom
        assert "-T3" in nmap_custom
        assert "--top-ports" not in nmap_custom and "-T4" not in nmap_custom

        nuclei_custom = capabilities.build_argv(
            capabilities.require_tool("nuclei_scan"),
            {"target": "https://example.com", "tags": "cve", "severity": "critical", "rate_limit": 20},
        )
        assert nuclei_custom.count("-severity") == 1 and "critical" in nuclei_custom
        assert "-tags" in nuclei_custom and "-rl" in nuclei_custom

        ffuf_custom = capabilities.build_argv(
            capabilities.require_tool("ffuf_fuzz"),
            {"url": "https://example.com/FUZZ", "wordlist": "/tmp/wl.txt", "rate_limit": 30},
        )
        assert "-rate" in ffuf_custom and "30" in ffuf_custom

        mg_cap = capabilities.require_tool("maigret")
        assert "2500+" not in mg_cap.description
        mg_custom = capabilities.build_argv(mg_cap, {"username": "alice", "top_sites": 15})
        assert mg_custom.count("--top-sites") == 1 and "15" in mg_custom


# ════════════════════════════════════════════════════════════════════════
# 2. P0 + P1 Collectors (Mocked HTTP, No Live Network, Hard Security)
# ════════════════════════════════════════════════════════════════════════

class TestStage3Collectors:
    def test_subdomain_takeover_and_passive_gate(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "cloudflare-dns.com" in u and "type=CNAME" in u:
                return httpx.Response(200, json={"Answer": [{"data": "unclaimed.github.io."}]})
            if "cloudflare-dns.com" in u:
                return httpx.Response(200, json={"Answer": []})
            return httpx.Response(404, text="<html>There isn't a GitHub Pages site here.</html>")

        monkeypatch.setattr(subdomain_takeover, "make_client", _mock_client_factory(handler))
        monkeypatch.setattr(subdomain_takeover, "fetch_safe", _mock_fetch_safe_with_handler(handler))

        scope = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["example.com"])
        out = asyncio.run(subdomain_takeover.collect({"subdomain": "blog.example.com"}, scope=scope))
        assert out.exit_code == 0
        parsed = takeover_parser.parse(out.stdout, "blog.example.com")
        vulns = [e for e in parsed.entities if e.type == EntityType.VULNERABILITY]
        assert len(vulns) == 1
        assert vulns[0].attributes["takeover"] == "true"
        assert vulns[0].upstream_origin == "subdomain_takeover"

        # PASSIVE blocks touches_target=True probes at policy gate.
        dec = policy.check_capability(
            capabilities.require_tool("subdomain_takeover"),
            {"subdomain": "blog.example.com"},
            ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"]),
        )
        assert dec.allowed is False
        assert dec.rule_reason_code == "PASSIVE_PROFILE_BLOCKS_TARGET"

    def test_cloud_buckets_unlocks_org_and_classifies_acls(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "acme-corp.s3.amazonaws.com" in u:
                return httpx.Response(200, text="<ListBucketResult><Name>acme-corp</Name></ListBucketResult>")
            if "storage.googleapis.com/acme-corp" in u:
                return httpx.Response(403, text="AccessDenied")
            return httpx.Response(404, text="NoSuchBucket")

        monkeypatch.setattr(cloud_buckets, "make_client", _mock_client_factory(handler))
        monkeypatch.setattr(cloud_buckets, "fetch_safe", _mock_fetch_safe_with_handler(handler))

        scope = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["acme.com"])
        dec = policy.check_capability(
            capabilities.require_tool("cloud_buckets"),
            {"target": "Acme Corp"},
            scope,
        )
        assert dec.allowed is True

        out = asyncio.run(cloud_buckets.collect({"target": "Acme Corp"}, scope=scope))
        assert out.exit_code == 0
        parsed = cloud_buckets_parser.parse(out.stdout, "Acme Corp")
        vulns = [e for e in parsed.entities if e.type == EntityType.VULNERABILITY]
        urls = [e for e in parsed.entities if e.type == EntityType.URL]
        assert len(vulns) == 1
        assert vulns[0].attributes["exposure"] == "public_listable"
        assert any("storage.googleapis.com/acme-corp" in u.value for u in urls)

    def test_repo_secrets_never_persists_raw_secrets(self, tmp_path: Path, monkeypatch):
        raw_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        raw_pat = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        raw_high = "SuperHighEntropySecretValueXYZ123987654!!"
        leak_body = f"AWS={raw_aws}\nPAT={raw_pat}\napi_secret='{raw_high}'\n"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=leak_body)

        monkeypatch.setattr(repo_secrets, "make_client", _mock_client_factory(handler))
        monkeypatch.setattr(repo_secrets, "fetch_safe", _mock_fetch_safe_with_handler(handler))

        out = asyncio.run(repo_secrets.collect({"target": "acme/webapp"}, scope=ScopeConfig()))
        assert out.exit_code == 0
        for raw in (raw_aws, raw_pat, raw_high):
            assert raw not in out.stdout
            assert raw not in out.stderr

        # Ingest into ERKGStore and build dossier -> zero raw token anywhere.
        store = ERKGStore(tmp_path / "sec.sqlite3")
        try:
            support.bootstrap(store)
            art_id = support.artifact(store, "repo_secrets")
            parsed = repo_secrets_parser.parse(out.stdout, "acme/webapp")
            EvidenceIngestor(store).ingest(
                support.DEFAULT_INV,
                parsed,
                artifact_id=art_id,
                tool_id="repo_secrets",
                accepted_types=[EntityType.CREDENTIAL, EntityType.VULNERABILITY],
                timestamp="2026-12-08T00:00:00Z",
            )
            dossier = reporting.build_dossier(store, support.DEFAULT_INV)
            md = reporting.render_markdown(dossier)
            for raw in (raw_aws, raw_pat, raw_high):
                assert raw not in md
                assert raw not in json.dumps(dossier)
        finally:
            store.close()
        raw_db_bytes = (tmp_path / "sec.sqlite3").read_bytes()
        for raw in (raw_aws, raw_pat, raw_high):
            assert raw.encode("utf-8") not in raw_db_bytes

    def test_doc_metadata_pdf_ooxml_xxe_and_25mib_bounds(self, tmp_path: Path):
        pdf_bytes = _make_sample_pdf(
            author="Jane Author",
            company="Acme Internal Co",
            body_text="Mail: jdoe@example.com Path: C:\\Users\\jdoe\\docs\\plan.pdf https://intranet.example.com/wiki",
        )
        pdf_path = tmp_path / "sample.pdf"
        pdf_path.write_bytes(pdf_bytes)

        # Offline local file_path allowed in PASSIVE!
        dec_local = policy.check_capability(
            capabilities.require_tool("doc_metadata"),
            {"file_path": str(pdf_path)},
            ScopeConfig(profile=OperationalProfile.PASSIVE),
        )
        assert dec_local.allowed is True
        dec_remote = policy.check_capability(
            capabilities.require_tool("doc_metadata"),
            {"url": "https://example.com/a.pdf"},
            ScopeConfig(profile=OperationalProfile.PASSIVE),
        )
        assert dec_remote.allowed is False

        out_pdf = asyncio.run(doc_metadata.collect({"file_path": str(pdf_path)}, scope=ScopeConfig()))
        assert out_pdf.exit_code == 0, out_pdf.error_message
        parsed_pdf = doc_parser.parse(out_pdf.stdout, str(pdf_path))
        by_type = {(e.type, e.value) for e in parsed_pdf.entities}
        assert (EntityType.PERSON, "Jane Author") in by_type
        assert (EntityType.EMAIL, "jdoe@example.com") in by_type
        assert (EntityType.USERNAME, "jdoe") in by_type
        assert (EntityType.ORGANIZATION, "Acme Internal Co") in by_type

        docx_path = tmp_path / "sample.docx"
        docx_path.write_bytes(
            _make_sample_docx(
                author="Alice OOXML",
                company="Meridian Ltd",
                doc_text="Contact sec@example.org /home/alice_dev/build.sh https://portal.example.org/app",
            )
        )
        out_docx = asyncio.run(doc_metadata.collect({"file_path": str(docx_path)}, scope=ScopeConfig()))
        assert out_docx.exit_code == 0, out_docx.error_message
        parsed_docx = doc_parser.parse(out_docx.stdout, str(docx_path))
        assert any(e.type == EntityType.USERNAME and e.value == "alice_dev" for e in parsed_docx.entities)

        # XXE rejection
        xxe_docx = tmp_path / "xxe.docx"
        xxe_docx.write_bytes(
            _make_sample_docx(
                author="Bob",
                company="Evil",
                doc_text="",
                extra_xml='<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
            )
        )
        out_xxe = asyncio.run(doc_metadata.collect({"file_path": str(xxe_docx)}, scope=ScopeConfig()))
        assert out_xxe.exit_code == 1
        assert "xxe" in out_xxe.error_message.lower() or "doctype" in out_xxe.error_message.lower()

        # > 25 MiB OOXML bomb rejected before OOM
        bomb_docx = tmp_path / "bomb.docx"
        bomb_docx.write_bytes(_make_docx_bomb_bytes(26 * 1024 * 1024))
        out_bomb_docx = asyncio.run(doc_metadata.collect({"file_path": str(bomb_docx)}, scope=ScopeConfig()))
        assert out_bomb_docx.exit_code == 1
        assert str(doc_metadata.MAX_DOC_UNCOMPRESSED_BYTES) in out_bomb_docx.error_message

        # > 25 MiB PDF stream bomb rejected
        bomb_pdf = tmp_path / "bomb.pdf"
        bomb_pdf.write_bytes(_make_pdf_bomb_bytes(26 * 1024 * 1024))
        out_bomb_pdf = asyncio.run(doc_metadata.collect({"file_path": str(bomb_pdf)}, scope=ScopeConfig()))
        assert out_bomb_pdf.exit_code == 1
        assert str(doc_metadata.MAX_DOC_UNCOMPRESSED_BYTES) in out_bomb_pdf.error_message

    def test_cve_enrich_attaches_metrics_to_nuclei_vulnerability(self, tmp_path: Path, monkeypatch):
        cve_enrich.reset_kev_cache()

        def handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "services.nvd.nist.gov" in u:
                return httpx.Response(200, json={
                    "vulnerabilities": [{
                        "cve": {
                            "descriptions": [{"lang": "en", "value": "Critical RCE"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                            "weaknesses": [{"description": [{"value": "CWE-94"}]}],
                        }
                    }]
                })
            if "api.first.org" in u:
                return httpx.Response(200, json={"data": [{"epss": "0.9412", "percentile": "0.9910"}]})
            if "cisa.gov" in u:
                return httpx.Response(200, json={
                    "vulnerabilities": [{"cveID": "CVE-2024-99999", "dueDate": "2026-07-01", "knownRansomwareCampaignUse": "Known"}]
                })
            return httpx.Response(404)

        monkeypatch.setattr(cve_enrich, "make_client", _mock_client_factory(handler))
        nuclei_raw = json.dumps({
            "template-id": "apache-rce",
            "info": {"name": "Apache Test RCE", "severity": "critical", "classification": {"cve-id": ["CVE-2024-99999"]}},
            "matched-at": "https://api.example.com/",
        })
        store = ERKGStore(tmp_path / "cve.sqlite3")
        try:
            support.bootstrap(store)
            a1 = support.artifact(store, "nuclei_scan")
            EvidenceIngestor(store).ingest(
                support.DEFAULT_INV,
                nuclei_parser.parse(nuclei_raw, "example.com"),
                artifact_id=a1,
                tool_id="nuclei_scan",
                accepted_types=[EntityType.VULNERABILITY, EntityType.URL, EntityType.SERVICE],
                timestamp="2026-12-08T00:00:00Z",
            )
            vulns = store.list_entities(support.DEFAULT_INV, types=[EntityType.VULNERABILITY])
            assert len(vulns) == 1
            vuln_label = vulns[0].canonical_value

            out = asyncio.run(cve_enrich.collect({"vulnerability": vuln_label}, scope=ScopeConfig()))
            assert out.exit_code == 0
            a2 = support.artifact(store, "cve_enrich", suffix="2")
            EvidenceIngestor(store).ingest(
                support.DEFAULT_INV,
                cve_parser.parse(out.stdout, vuln_label),
                artifact_id=a2,
                tool_id="cve_enrich",
                accepted_types=[EntityType.VULNERABILITY],
                timestamp="2026-12-08T00:01:00Z",
            )
            claims = store.list_claims(support.DEFAULT_INV, subject_id=vulns[0].entity_id)
            attrs = {c.predicate.split(":", 1)[1]: c.object_literal for c in claims if c.predicate.startswith("HAS_ATTRIBUTE:") and c.object_literal is not None}
            assert attrs["cvss_v3"] == "9.8"
            assert attrs["epss_score"] == "0.9412"
            assert attrs["cisa_kev"] == "true"
            assert attrs["due_date"] == "2026-07-01"
        finally:
            store.close()
            cve_enrich.reset_kev_cache()

    def test_cti_reputation_collectors_and_no_contradiction(self, tmp_path: Path, tmp_hub_home: Path, monkeypatch):
        clear_secrets()
        try:
            # Missing keys fail cleanly with AUTHORIZATION_REQUIRED.
            assert asyncio.run(cti_reputation.collect_urlscan({"target": "example.com"})).error_code == ErrorCode.AUTHORIZATION_REQUIRED
            credentials.save_provider("urlscan", {"api_key": "us-key-123"}, sync_config=False)
            credentials.save_provider("greynoise", {"api_key": "gn-key-123"}, sync_config=False)
            credentials.save_provider("abuseipdb", {"api_key": "ab-key-123"}, sync_config=False)
            credentials.save_provider("otx", {"api_key": "otx-key-123"}, sync_config=False)

            def handler(request: httpx.Request) -> httpx.Response:
                u = str(request.url)
                if "urlscan.io" in u:
                    return httpx.Response(200, json={"results": [{"verdicts": {"overall": {"malicious": True}}, "page": {"ip": "198.51.100.77", "url": "https://example.com/bad"}}]})
                if "greynoise.io" in u:
                    return httpx.Response(200, json={"classification": "malicious", "noise": True, "name": "Scanner"})
                if "abuseipdb.com" in u:
                    return httpx.Response(200, json={"data": {"abuseConfidenceScore": 92, "totalReports": 15, "isp": "BadHost"}})
                if "otx.alienvault.com" in u:
                    return httpx.Response(200, json={"pulse_info": {"count": 4}, "reputation": 2})
                return httpx.Response(404)

            monkeypatch.setattr(cti_reputation, "make_client", _mock_client_factory(handler))
            o_us = asyncio.run(cti_reputation.collect_urlscan({"target": "example.com"}))
            o_gn = asyncio.run(cti_reputation.collect_greynoise({"ip": "198.51.100.77"}))
            o_ab = asyncio.run(cti_reputation.collect_abuseipdb({"ip": "198.51.100.77"}))
            o_otx = asyncio.run(cti_reputation.collect_otx({"target": "198.51.100.77"}))
            assert all(x.exit_code == 0 for x in (o_us, o_gn, o_ab, o_otx))

            store = ERKGStore(tmp_path / "cti.sqlite3")
            try:
                support.bootstrap(store)
                for idx, (tool_id, out_obj) in enumerate(
                    [("greynoise_lookup", o_gn), ("abuseipdb_lookup", o_ab), ("otx_lookup", o_otx)], start=1
                ):
                    aid = support.artifact(store, tool_id, suffix=str(idx))
                    EvidenceIngestor(store).ingest(
                        support.DEFAULT_INV,
                        cti_parser.parse(out_obj.stdout, "198.51.100.77"),
                        artifact_id=aid,
                        tool_id=tool_id,
                        accepted_types=[EntityType.IP],
                        timestamp="2026-12-08T00:00:00Z",
                    )
                assert store.list_contradictions(support.DEFAULT_INV) == []
            finally:
                store.close()
        finally:
            clear_secrets()


def _mock_fetch_safe_with_handler(handler):
    async def _fetch_safe(client, url, *, validate=None, scope=None, enforce_allowlist=False, max_hops=3, max_bytes=200*1024, method="GET"):
        res = await client.request(method, url)
        return _http.FetchResult(
            url=str(res.url),
            status_code=int(res.status_code),
            headers=_http.header_map(res),
            body=res.content[:max_bytes],
        )
    return _fetch_safe


# ════════════════════════════════════════════════════════════════════════
# 3. OPSEC Proxy, UA Profile, AIMD Limiter & Per-Host RPS
# ════════════════════════════════════════════════════════════════════════

class TestOpsecAimdAndPerHostRate:
    def test_proxy_ua_profile_and_aimd_backoff(self, tmp_hub_home: Path):
        cooldown.reset_cache()
        try:
            with pytest.raises(ValueError):
                ScopeConfig(proxy_url="ftp://127.0.0.1:21")

            scope = ScopeConfig(
                proxy_url="socks5h://127.0.0.1:9050",
                ua_profile="browser",
                target_max_rps=2.0,
            )

            async def _build_and_close():
                c = _http.make_client(timeout_sec=10, scope=scope)
                ua = c.headers.get("User-Agent")
                px = getattr(c, "_osint_proxy_url", None)
                await c.aclose()
                return ua, px

            ua, px = asyncio.run(_build_and_close())
            assert px == "socks5h://127.0.0.1:9050"
            assert ua == _http.UA_PROFILES["browser"]
            assert _http.parse_retry_after("120") == 120
            assert _http.parse_retry_after("99999", cap_sec=3600) == 3600

            # HTTP 429 + Retry-After: 2 triggers AIMD decay + bounded 2s cooldown (NOT 24h).
            st = cooldown.record_throttle("urlscan_lookup", retry_after=2, base_rps=2.0, now=1000.0)
            assert st["last_wait_sec"] == 2
            assert st["current_rps"] == pytest.approx(1.0)
            assert cooldown.is_cooling("urlscan_lookup", now=1001.0) is True
            assert cooldown.is_cooling("urlscan_lookup", now=1003.0) is False

            # 3 consecutive successes recover +10%.
            cooldown.record_success("urlscan_lookup", base_rps=2.0, now=1004.0)
            cooldown.record_success("urlscan_lookup", base_rps=2.0, now=1005.0)
            recovered = cooldown.record_success("urlscan_lookup", base_rps=2.0, now=1006.0)
            assert recovered == pytest.approx(1.1)
        finally:
            cooldown.reset_cache()

    def test_proxy_dns_leak_prevention_trust_env_false_and_cred_scrub(self, monkeypatch):
        from hub.security.redaction import redact, scrub_proxy_credentials

        clear_secrets()
        try:
            monkeypatch.setenv("HTTP_PROXY", "http://evil-env-proxy.invalid:8888")
            monkeypatch.setenv("HTTPS_PROXY", "http://evil-env-proxy.invalid:8888")

            # 1. Direct client has trust_env=False and installs _PinnedIPBackend.
            async def _check_direct_and_socks():
                c_direct = _http.make_client(timeout_sec=10, scope=ScopeConfig())
                try:
                    assert getattr(c_direct, "_trust_env", False) is False
                    assert isinstance(c_direct._transport._pool._network_backend, _http._PinnedIPBackend)

                    dns_calls: list[str] = []

                    def _spy_dns(host: str):
                        dns_calls.append(host)
                        return True, ["93.184.216.34"], "public"

                    monkeypatch.setattr(_http, "resolve_safe_ips", _spy_dns)
                    monkeypatch.setattr(
                        c_direct,
                        "stream",
                        lambda method, url, **kw: (_ for _ in ()).throw(httpx.HTTPError("direct probe")),
                    )
                    res_direct = await _http.fetch_safe(c_direct, "https://example.com/")
                    assert res_direct.error_code == ErrorCode.SPAWN_ERROR
                    assert dns_calls == ["example.com"]
                finally:
                    await c_direct.aclose()

                # 2. socks5h:// skips local resolve_safe_ips() (no DNS leak), blocks metadata/localhost, scrubs user:pass@.
                proxy_scope = ScopeConfig(proxy_url="socks5h://proxyuser:SuperSecretPass99@127.0.0.1:9050")
                c_socks = _http.make_client(timeout_sec=10, scope=proxy_scope)
                try:
                    assert getattr(c_socks, "_trust_env", False) is False

                    def _fail_dns(host: str):
                        raise AssertionError(f"resolve_safe_ips must NOT run under socks5h ({host})")

                    monkeypatch.setattr(_http, "resolve_safe_ips", _fail_dns)

                    blocked_meta = await _http.fetch_safe(c_socks, "http://169.254.169.254/latest/meta-data/")
                    assert blocked_meta.error_code == ErrorCode.SCOPE_BLOCKED
                    blocked_local = await _http.fetch_safe(c_socks, "http://localhost:8000/")
                    assert blocked_local.error_code == ErrorCode.SCOPE_BLOCKED
                    for shorthand in ("127.1", "2130706433", "0x7f.1", "0177.0.0.1"):
                        assert _http._assert_safe_host_offline(shorthand)[0] is False
                        blocked_sh = await _http.fetch_safe(c_socks, f"http://{shorthand}/")
                        assert blocked_sh.error_code == ErrorCode.SCOPE_BLOCKED
                        with pytest.raises(ValueError):
                            _http.validated_endpoint(f"socks5h://{shorthand}:9050", proxy=True)

                    monkeypatch.setattr(
                        c_socks,
                        "stream",
                        lambda method, url, **kw: (_ for _ in ()).throw(
                            httpx.HTTPError("failed via socks5h://proxyuser:SuperSecretPass99@127.0.0.1:9050")
                        ),
                    )
                    err_res = await _http.fetch_safe(c_socks, "https://public.example.org/")
                    assert err_res.error_code == ErrorCode.SPAWN_ERROR
                    assert "proxyuser" not in err_res.error
                    assert "SuperSecretPass99" not in err_res.error
                finally:
                    await c_socks.aclose()

            asyncio.run(_check_direct_and_socks())
            scrubbed = scrub_proxy_credentials("socks5h://alice:s3cr3t@127.0.0.1:9050")
            assert "s3cr3t" not in scrubbed and "alice" not in scrubbed
            assert "socks5h://***@127.0.0.1:9050" == scrubbed
            assert "SuperSecretPass99" not in redact("proxyurl=socks5h://u:SuperSecretPass99@host:9050")
        finally:
            clear_secrets()

    def test_concurrent_tools_share_target_max_rps_and_runtime_aimd(self, tmp_hub_home: Path, isolated_mock_registry):
        cooldown.reset_cache()
        try:
            call_times: list[float] = []

            async def fake_collect(params, *, timeout_sec=10, scope=None):
                call_times.append(time.monotonic())
                return BuiltinOutput(stdout=json.dumps({"ok": True}), exit_code=0)

            async def rate_limited_collect(params, *, timeout_sec=10, scope=None):
                return BuiltinOutput(
                    exit_code=1,
                    stderr="Retry-After: 2",
                    error_code=ErrorCode.RATE_LIMITED,
                    error_message="429 too many requests; Retry-After: 2",
                    retry_after_sec=2.0,
                )

            import sys
            import types

            mod = types.ModuleType("tests._stage3_dyn")
            mod.ok = fake_collect
            mod.rl = rate_limited_collect
            sys.modules["tests._stage3_dyn"] = mod

            cap1 = ToolCapability(
                tool_id="tool_host_a", display_name="A", description="A",
                accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.URL],
                parameters={"domain": ParameterSpec(name="domain", format="domain")},
                rate_limit_rps=50.0,
                invocation=InvocationSpec(kind="builtin", builtin_ref="tests._stage3_dyn:ok"),
                parser_ref="hub.tools.parsers.http_headers:parse",
            )
            cap2 = ToolCapability(
                tool_id="tool_host_b", display_name="B", description="B",
                accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.URL],
                parameters={"domain": ParameterSpec(name="domain", format="domain")},
                rate_limit_rps=50.0,
                invocation=InvocationSpec(kind="builtin", builtin_ref="tests._stage3_dyn:ok"),
                parser_ref="hub.tools.parsers.http_headers:parse",
            )
            cap_rl = ToolCapability(
                tool_id="tool_host_rl", display_name="RL", description="RL",
                accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.URL],
                parameters={"domain": ParameterSpec(name="domain", format="domain")},
                rate_limit_rps=4.0,
                invocation=InvocationSpec(kind="builtin", builtin_ref="tests._stage3_dyn:rl"),
                parser_ref="hub.tools.parsers.http_headers:parse",
            )

            async def _run():
                rt = ToolRuntime(max_concurrent_tools=4)
                ctx = RunContext(
                    investigation_id="inv_rate",
                    entity_id="ent_1",
                    scope=ScopeConfig(allow_domains=["example.com"], target_max_rps=2.0),
                )
                try:
                    await asyncio.gather(
                        rt.run(cap1, {"domain": "example.com"}, ctx),
                        rt.run(cap2, {"domain": "example.com"}, ctx),
                    )
                    res_rl = await rt.run(cap_rl, {"domain": "example.com"}, ctx)
                    return res_rl
                finally:
                    await rt.aclose()

            res_rl = asyncio.run(_run())
            assert len(call_times) == 2
            assert abs(call_times[1] - call_times[0]) >= 0.42
            assert res_rl.error_code == ErrorCode.RATE_LIMITED
            state = cooldown.aimd_state("tool_host_rl")
            assert state["last_wait_sec"] == 2
            assert state["current_rps"] == pytest.approx(2.0)
        finally:
            cooldown.reset_cache()


# ════════════════════════════════════════════════════════════════════════
# 4. All 10 YAML Correlation Rules (Positive + Negative) & Surfaces
# ════════════════════════════════════════════════════════════════════════

class TestYamlCorrelationEngine:
    def _seed_case(self, tmp_path: Path, inv_id: str) -> ERKGStore:
        store = ERKGStore(tmp_path / f"{inv_id}.sqlite3")
        support.bootstrap(store, inv_id)
        return store

    @pytest.mark.parametrize("rule_id", [
        "kev_high_epss_exposed",
        "subdomain_takeover",
        "public_cloud_bucket",
        "exposed_repo_secret",
        "exposed_sensitive_endpoint",
        "doc_metadata_internal_leak",
        "multi_feed_malicious_ip",
        "shared_infra_cluster",
        "weak_mail_posture_with_emails",
        "unresolved_high_conf_contradiction",
    ])
    def test_all_10_builtin_rules_positive_and_negative(self, tmp_path: Path, rule_id: str):
        rules = {r.rule_id: r for r in load_rules()}
        assert len(rules) == 10 and rule_id in rules

        pos_store = self._seed_case(tmp_path, f"pos_{rule_id}")
        neg_store = self._seed_case(tmp_path, f"neg_{rule_id}")
        try:
            a1 = support.artifact(pos_store, "tool_one", suffix="1", investigation_id=f"pos_{rule_id}")
            a2 = support.artifact(pos_store, "tool_two", suffix="2", investigation_id=f"pos_{rule_id}")
            n1 = support.artifact(neg_store, "tool_neg", suffix="n1", investigation_id=f"neg_{rule_id}")
            n2 = support.artifact(neg_store, "tool_neg2", suffix="n2", investigation_id=f"neg_{rule_id}")
            ing_pos = EvidenceIngestor(pos_store)
            ing_neg = EvidenceIngestor(neg_store)

            if rule_id == "kev_high_epss_exposed":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.VULNERABILITY, value="CVE-2024-0001", attributes={"cisa_kev": "true", "epss_score": "0.8"})]), artifact_id=a1, tool_id="cve_enrich", accepted_types=[EntityType.VULNERABILITY], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.VULNERABILITY, value="CVE-2024-0002", attributes={"cisa_kev": "false", "epss_score": "0.02", "cvss_v3": "4.0"})]), artifact_id=n1, tool_id="cve_enrich", accepted_types=[EntityType.VULNERABILITY], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "subdomain_takeover":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.VULNERABILITY, value="Subdomain Takeover (github_pages): b.example.com", attributes={"takeover": "true"})]), artifact_id=a1, tool_id="subdomain_takeover", accepted_types=[EntityType.VULNERABILITY], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.SUBDOMAIN, value="ok.example.com")]), artifact_id=n1, tool_id="subdomain_takeover", accepted_types=[EntityType.SUBDOMAIN], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "public_cloud_bucket":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.VULNERABILITY, value="Public Cloud Bucket (aws_s3, public_listable): https://acme.s3.amazonaws.com/", attributes={"exposure": "public_listable"})]), artifact_id=a1, tool_id="cloud_buckets", accepted_types=[EntityType.VULNERABILITY], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.URL, value="https://acme.s3.amazonaws.com/", attributes={"exposure": "exists_private"})]), artifact_id=n1, tool_id="cloud_buckets", accepted_types=[EntityType.URL], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "exposed_repo_secret":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.CREDENTIAL, value="aws_access_key:AKIA...XY#1234", attributes={"secret_sha256": "a" * 64})]), artifact_id=a1, tool_id="repo_secrets", accepted_types=[EntityType.CREDENTIAL], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.REPOSITORY, value="acme/clean")]), artifact_id=n1, tool_id="repo_secrets", accepted_types=[EntityType.REPOSITORY], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "exposed_sensitive_endpoint":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.URL, value="https://example.com/.env", attributes={"status_code": "200"})]), artifact_id=a1, tool_id="ffuf_fuzz", accepted_types=[EntityType.URL], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.URL, value="https://example.com/about", attributes={"status_code": "200"})]), artifact_id=n1, tool_id="ffuf_fuzz", accepted_types=[EntityType.URL], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "doc_metadata_internal_leak":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.USERNAME, value="jdoe", attributes={"doc_leak": "true", "internal_paths": "C:\\Users\\jdoe\\a.pdf"})]), artifact_id=a1, tool_id="doc_metadata", accepted_types=[EntityType.USERNAME], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.HASH, value="b" * 64, attributes={"format": "pdf"})]), artifact_id=n1, tool_id="doc_metadata", accepted_types=[EntityType.HASH], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "multi_feed_malicious_ip":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.IP, value="198.51.100.77", attributes={"malicious": "true"}, upstream_origin="greynoise.io")]), artifact_id=a1, tool_id="greynoise_lookup", accepted_types=[EntityType.IP], timestamp="2026-12-08T00:00:00Z")
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.IP, value="198.51.100.77", attributes={"malicious": "true"}, upstream_origin="abuseipdb.com")]), artifact_id=a2, tool_id="abuseipdb_lookup", accepted_types=[EntityType.IP], timestamp="2026-12-08T00:01:00Z")
                # Negative: two distinct tools sharing the same upstream_origin collapse to 1 and do NOT fire rule 07.
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.IP, value="198.51.100.88", attributes={"malicious": "true"}, upstream_origin="shared_feed")]), artifact_id=n1, tool_id="tool_x", accepted_types=[EntityType.IP], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.IP, value="198.51.100.88", attributes={"malicious": "true"}, upstream_origin="shared_feed")]), artifact_id=n2, tool_id="tool_y", accepted_types=[EntityType.IP], timestamp="2026-12-08T00:01:00Z")
            elif rule_id == "shared_infra_cluster":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="alpha.example.com", attributes={"mmh3": "12345678"}), EntityCandidate(type=EntityType.DOMAIN, value="beta.example.com", attributes={"mmh3": "12345678"})]), artifact_id=a1, tool_id="favicon_hash", accepted_types=[EntityType.DOMAIN], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="solo.example.com", attributes={"mmh3": "999999"})]), artifact_id=n1, tool_id="favicon_hash", accepted_types=[EntityType.DOMAIN], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "weak_mail_posture_with_emails":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="example.com", attributes={"dmarc": "missing", "spf": "~all"}), EntityCandidate(type=EntityType.EMAIL, value="ceo@example.com")]), artifact_id=a1, tool_id="dns_lookup", accepted_types=[EntityType.DOMAIN, EntityType.EMAIL], timestamp="2026-12-08T00:00:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="example.com", attributes={"dmarc": "p=reject", "spf": "-all"}), EntityCandidate(type=EntityType.EMAIL, value="ceo@example.com")]), artifact_id=n1, tool_id="dns_lookup", accepted_types=[EntityType.DOMAIN, EntityType.EMAIL], timestamp="2026-12-08T00:00:00Z")
            elif rule_id == "unresolved_high_conf_contradiction":
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="example.com", attributes={"org": "Acme A"}, upstream_origin="rdap")]), artifact_id=a1, tool_id="rdap_lookup", accepted_types=[EntityType.DOMAIN], timestamp="2026-12-08T00:00:00Z")
                ing_pos.ingest("pos_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="example.com", attributes={"org": "Beta B"}, upstream_origin="whois")]), artifact_id=a2, tool_id="whois_lookup", accepted_types=[EntityType.DOMAIN], timestamp="2026-12-08T00:01:00Z")
                ing_neg.ingest("neg_" + rule_id, ParseOutput(entities=[EntityCandidate(type=EntityType.DOMAIN, value="example.com", attributes={"org": "Acme A"}, upstream_origin="rdap")]), artifact_id=n1, tool_id="rdap_lookup", accepted_types=[EntityType.DOMAIN], timestamp="2026-12-08T00:00:00Z")

            pos_hits = [f for f in evaluate_correlation(pos_store, "pos_" + rule_id) if f.rule_id == rule_id]
            neg_hits = [f for f in evaluate_correlation(neg_store, "neg_" + rule_id) if f.rule_id == rule_id]
            assert len(pos_hits) >= 1, f"{rule_id} failed to fire on positive fixture"
            assert all(isinstance(h, CorrelatedFinding) and len(h.cited_artifact_ids) >= 1 for h in pos_hits)
            assert len(neg_hits) == 0, f"{rule_id} unexpectedly fired on negative fixture: {neg_hits}"
        finally:
            pos_store.close()
            neg_store.close()

    def test_custom_rules_dir_dossier_cli_rest_and_mcp_findings(self, tmp_path: Path, tmp_hub_home: Path, capsys):
        svc = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        created = svc.create("example.com", overrides={"target_id": "corr_case"})
        tid = created["target_id"]
        store = svc._open_store(tid)
        try:
            art = support.artifact(store, "subdomain_takeover", investigation_id=tid)
            EvidenceIngestor(store).ingest(
                tid,
                ParseOutput(entities=[EntityCandidate(type=EntityType.VULNERABILITY, value="Subdomain Takeover (heroku): app.example.com", attributes={"takeover": "true"})]),
                artifact_id=art,
                tool_id="subdomain_takeover",
                accepted_types=[EntityType.VULNERABILITY],
                timestamp="2026-12-08T00:00:00Z",
            )
            dossier = reporting.build_dossier(store, tid)
            assert dossier["summary"]["correlated_finding_count"] >= 1
            assert any(cf["rule_id"] == "subdomain_takeover" for cf in dossier["correlated_findings"])
            assert "## 9. Correlated Attack-Path Findings" in reporting.render_markdown(dossier)
            assert "9. Correlated Attack-Path Findings" in reporting.render_html(dossier)
        finally:
            store.close()

        # Custom --rules-dir
        custom_dir = tmp_path / "custom_rules"
        custom_dir.mkdir()
        (custom_dir / "custom_rule.yaml").write_text(
            yaml.safe_dump({
                "schema_version": "1.0.0",
                "rule_id": "custom_heroku_tag",
                "title": "Custom Heroku Pattern",
                "severity": "medium",
                "risk_score": 6.0,
                "attack_path": ["Subdomain mentions heroku"],
                "remediation": "Verify Heroku app ownership.",
                "match": {
                    "kind": "entity_match",
                    "any_of": [{"entity_types": ["vulnerability"], "value_regex_any": ["(?i)heroku"]}],
                },
            }),
            encoding="utf-8",
        )
        assert cli.main(["findings", tid, "--rules-dir", str(custom_dir), "--json"]) == 0
        cli_json = json.loads(capsys.readouterr().out)
        assert any(f["rule_id"] == "custom_heroku_tag" for f in cli_json["findings"])

        # REST GET /api/investigations/{target_id}/findings
        app = create_app(svc)
        with TestClient(app) as client:
            res = client.get(f"/api/investigations/{tid}/findings")
            assert res.status_code == 200, res.text
            assert any(f["rule_id"] == "subdomain_takeover" for f in res.json()["findings"])

        # MCP findings tool
        mcp_res = mcp_server.findings(tid)
        assert mcp_res["status"] == "ok"
        assert any(f["rule_id"] == "subdomain_takeover" for f in mcp_res["findings"])
