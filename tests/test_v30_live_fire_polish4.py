"""Offline deterministic regression suite for Live-Fire Torture Test #2 (LF-20 .. LF-27)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pypdf import PdfReader
import pytest

from ee import licensing
from ee.reporting import branding as ee_branding
from hub.erkg.resolution import normalize_organization, normalize_person
from hub.ingest.pipeline import UnsupportedFormatError
from hub.ingest.store import default_ledger_path
from hub.investigation.engine import InvestigationEngine
from hub.models import (
    EdgeType,
    Entity,
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    ExecutionStatus,
    OperationalProfile,
    RoEEnvelope,
    ScopeConfig,
    utc_now,
)
from hub.security import roe as roe_mod
from hub.security import signing
from hub.service import InvestigationService
from hub.tools.builtin import dns_lookup as dns_builtin
from hub.tools.builtin import http_headers as http_builtin
from hub.tools.builtin import tls_cert as tls_builtin
from hub.tools.capabilities import get_tool
from hub.tools.parsers import dns_lookup as dns_parser
from hub.tools.parsers import http_headers as http_parser
from hub.tools.parsers import rdap_lookup as rdap_parser
from hub.tools.parsers import tls_cert as tls_parser


def _make_signed_case(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    case_id: str,
    target: str,
    allow_domains: list[str],
    allow_cidrs: list[str] | None = None,
    profile: OperationalProfile = OperationalProfile.STANDARD,
) -> tuple[InvestigationService, str]:
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path))
    priv_pem, pub_b64, _kid = signing.generate_keypair()
    monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
    now = datetime.now(timezone.utc)
    signed = roe_mod.sign_roe(
        RoEEnvelope(
            roe_id=f"roe-{case_id}",
            client_name="QA Client",
            engagement_id=f"eng-{case_id}",
            sow_reference_sha256="b" * 64,
            approved_by="QA Lead",
            issued_at=(now - timedelta(minutes=5)).isoformat(),
            valid_from=(now - timedelta(minutes=5)).isoformat(),
            valid_until=(now + timedelta(hours=4)).isoformat(),
            profile_cap=profile,
            allow_domains=allow_domains,
            allow_cidrs=allow_cidrs or [],
            allow_authorized_tools=False,
            allow_intrusive=False,
        ),
        priv_pem,
    )
    scope = ScopeConfig(
        profile=profile,
        allow_domains=list(allow_domains),
        allow_cidrs=list(allow_cidrs or []),
        allow_active_recon=(profile == OperationalProfile.DEEP),
        block_private_addresses=True,
        require_signed_roe=True,
        roe=signed,
    )
    svc = InvestigationService(
        engine_factory=lambda: InvestigationEngine(
            health_probe=lambda _cap: True,
            state_root=tmp_path / "investigations",
        )
    )
    res = svc.create(
        target,
        overrides={"target_id": case_id, "title": f"Case {target}", "scope": scope.model_dump(mode="json")},
    )
    assert res["status"] == "initialized"
    return svc, case_id


def _enable_ee_license(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv_pem, pub_b64, _kid = signing.generate_keypair()
    now = datetime.now(timezone.utc)
    signed = licensing.sign_license(
        {
            "license_id": "lic-lf2-polish4",
            "licensee": "QA Advisory LLC",
            "tier": "consultancy",
            "features": ["white_label_pdf", "white_label_docx"],
            "issued_at": (now - timedelta(days=1)).isoformat(),
            "expires_at": (now + timedelta(days=30)).isoformat(),
        },
        priv_pem,
    )
    lic_path = tmp_path / "ee_lic.json"
    lic_path.write_text(signed.model_dump_json(indent=2), encoding="utf-8")
    monkeypatch.setenv("AI_OSINT_HUB_EE_LICENSE_FILE", str(lic_path))
    monkeypatch.setattr("ee.licensing.DEFAULT_EE_PUBLIC_KEY_B64", pub_b64)


def _self_signed_der(*, common_name: str, san_names: list[str], expired: bool) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    if expired:
        not_before = now - timedelta(days=90)
        not_after = now - timedelta(days=5)
    else:
        not_before = now - timedelta(days=5)
        not_after = now + timedelta(days=90)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QA Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san_names]),
            critical=False,
        )
    )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_lf20_ee_section4_objects_and_pdf_wrapping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-20: EE DOCX/PDF Section 4 renders non-empty Object/Value cells and wraps cleanly."""
    _enable_ee_license(tmp_path, monkeypatch)
    svc, cid = _make_signed_case(
        tmp_path,
        monkeypatch,
        case_id="case_lf20",
        target="acme.example",
        allow_domains=["acme.example"],
    )
    store = svc.engine().open_store(cid)
    try:
        now = utc_now()
        with store.transaction():
            art = EvidenceArtifact(
                artifact_id="art_lf20_deadbeefcafe",
                investigation_id=cid,
                source_tool="tls_cert",
                invocation_params_hash="deadbeef" * 4,
                timestamp_utc=now,
                raw_evidence_snippet="tls cert parsed",
                raw_output_sha256="a1b2c3d4" * 8,
                parser_version="2.0.0",
                epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                confidence=0.85,
            )
            store.add_artifact(art)
            dom = next(e for e in store.list_entities(cid) if e.type == EntityType.DOMAIN)
            ip_ent = Entity(
                entity_id="ent_ip_lf20",
                investigation_id=cid,
                type=EntityType.IP,
                canonical_value="203.0.113.42",
                display_value="203.0.113.42",
                first_seen=now,
                last_seen=now,
            )
            store.insert_entity(cid, ip_ent)
            store.upsert_claim(
                cid,
                dom.entity_id,
                EdgeType.RESOLVES_TO.value,
                object_id=ip_ent.entity_id,
                artifact_id=art.artifact_id,
                source_tool="dns_lookup",
                timestamp=now,
            )
            store.upsert_claim(
                cid,
                dom.entity_id,
                "HAS_ATTRIBUTE:changed",
                object_literal="2026-12-10T23:10:13+00:00",
                artifact_id=art.artifact_id,
                source_tool="rdap_lookup",
                timestamp=now,
            )
    finally:
        store.close()

    report_res = svc.report(cid, fmt="json")
    report_data = json.loads(report_res["content"])
    sections = ee_branding.extract_deliverable_sections(report_data, ee_branding.load_branding())
    claims = sections["evidence_claims"]
    assert len(claims) >= 2
    assert all(c["object"] and c["object"] != "—" for c in claims)
    assert any("ip:203.0.113.42" in c["object"] for c in claims)
    assert any("2026-12-10T23:10:13+00:00" in c["object"] for c in claims)

    # Check PDF smart break hints preserve timestamps and split 64-char hashes + colon attrs
    docx = pytest.importorskip("docx")
    pytest.importorskip("reportlab")
    from reportlab.lib.styles import getSampleStyleSheet

    from ee.reporting import render_docx, render_pdf
    from ee.reporting.pdf import _format_cell_paragraph

    cell_style = getSampleStyleSheet()["Normal"]
    assert "\u200bchanged" in _format_cell_paragraph("HAS_ATTRIBUTE:changed", cell_style).text
    assert "2026-12-10T23:10:13+00:00" in _format_cell_paragraph("2026-12-10T23:10:13+00:00", cell_style).text
    assert "<br/>" in _format_cell_paragraph("f" * 64, cell_style).text

    docx_path = tmp_path / "out.docx"
    pdf_path = tmp_path / "out.pdf"
    docx_path.write_bytes(render_docx(report_data))
    pdf_path.write_bytes(render_pdf(report_data))

    doc = docx.Document(str(docx_path))
    table_text = "\n".join(cell.text for tbl in doc.tables for row in tbl.rows for cell in row.cells)
    assert "ip:203.0.113.42" in table_text
    assert "2026-12-10T23:10:13+00:00" in table_text
    assert any(tbl._tbl.xml.count("<w:tcMar>") > 0 for tbl in doc.tables)

    pdf_reader = PdfReader(str(pdf_path))
    pdf_text = "\n".join((page.extract_text() or "") for page in pdf_reader.pages)
    assert len(pdf_reader.pages) >= 1
    assert "ip:203.0.113.42" in pdf_text
    assert "2026-12-10T23:10:13+00:00" in pdf_text


def test_lf21_dns_dnspython_fallback_and_full_spf_dmarc(monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-21: DoH failure falls back to dnspython; SPF/DMARC up to 1024 chars avoid truncation."""
    monkeypatch.setattr(dns_builtin, "_resolve_blocking", lambda host: [("93.184.216.34", "AF_INET")])
    long_spf = "v=spf1 " + " ".join(f"ip4:198.51.100.{i}" for i in range(1, 25)) + " -all"
    assert len(long_spf) > 320

    async def _empty_doh(*_a, **_kw) -> dict[str, list[str]]:
        return {}

    def _fake_dnspython(host: str, _timeout: float) -> dict[str, list[str]]:
        assert host == "acme.example"
        return {
            "MX": ["10 mail.acme.example"],
            "TXT": [long_spf],
            "DMARC": ["v=DMARC1; p=reject; sp=reject;"],
        }

    monkeypatch.setattr(dns_builtin, "_query_doh_records", _empty_doh)
    monkeypatch.setattr(dns_builtin, "_query_dnspython_records", _fake_dnspython)
    res = asyncio.run(dns_builtin.collect({"target": "acme.example"}, timeout_sec=5, scope=ScopeConfig()))
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["records"]["MX"] == ["10 mail.acme.example"]
    parsed = dns_parser.parse(res.stdout, "acme.example")
    dom = next(e for e in parsed.entities if e.type == EntityType.DOMAIN)
    assert dom.attributes["spf_record"] == long_spf
    assert dom.attributes["dmarc_record"].startswith("v=DMARC1")


def test_lf22_tls_metadata_expired_vuln_and_zero_false_weak_hash() -> None:
    """LF-22: X.509 extraction populates key_bits/sig/sha256, expired cert attaches to wildcard host + VULN."""
    healthy_der = _self_signed_der(
        common_name="mozilla.org",
        san_names=["mozilla.org", "www.mozilla.org"],
        expired=False,
    )
    meta = tls_builtin._extract_x509_metadata(healthy_der)
    assert meta["key_bits"] == 2048
    assert meta["key_type"] == "RSA"
    assert "sha256" in str(meta["sig_algorithm"]).lower()
    assert len(str(meta["fingerprints"]["sha256"])) == 64
    assert meta["expired"] is False

    # Construct payload with fingerprint containing "md5" and "sha1" substrings — must NOT alert
    safe_stdout = json.dumps(
        {
            "host": "mozilla.org",
            "version": "TLSv1.3",
            "verified": True,
            "expired": False,
            "key_bits": 2048,
            "key_type": "RSA",
            "sig_algorithm": "sha256WithRSAEncryption",
            "fingerprints": {"sha256": "00md5111sha12222" * 4},
            "subject": {"commonName": "mozilla.org", "organizationName": "Mozilla Corporation"},
            "issuer": {"commonName": "WR2", "organizationName": "Google Trust Services"},
            "subjectAltName": [["DNS", "mozilla.org"], ["DNS", "www.mozilla.org"]],
            "notBefore": "2026-01-01T00:00:00Z",
            "notAfter": "2026-12-31T00:00:00Z",
        }
    )
    safe_parsed = tls_parser.parse(safe_stdout, "mozilla.org")
    assert not any(e.type == EntityType.VULNERABILITY for e in safe_parsed.entities)
    issuer_org = next(e for e in safe_parsed.entities if e.type == EntityType.ORGANIZATION and "Google" in e.value)
    assert issuer_org.metadata.get("pivotable") is False
    assert issuer_org.metadata.get("org_role") == "tls_issuer"

    # Expired wildcard SAN cert queried at expired.badssl.com
    expired_stdout = json.dumps(
        {
            "host": "expired.badssl.com",
            "version": "TLSv1.2",
            "verified": False,
            "expired": True,
            "verification_error": "certificate verify failed: certificate has expired",
            "key_bits": 2048,
            "key_type": "RSA",
            "sig_algorithm": "sha256WithRSAEncryption",
            "fingerprints": {"sha256": "a" * 64},
            "subject": {"commonName": "*.badssl.com"},
            "issuer": {"commonName": "DigiCert", "organizationName": "DigiCert Inc"},
            "subjectAltName": [["DNS", "*.badssl.com"], ["DNS", "badssl.com"]],
            "notBefore": "2015-04-09T00:00:00Z",
            "notAfter": "2015-04-12T23:59:59Z",
        }
    )
    exp_parsed = tls_parser.parse(expired_stdout, "expired.badssl.com")
    exp_host = next(e for e in exp_parsed.entities if e.value == "expired.badssl.com")
    assert exp_host.attributes["tls_expired"] is True
    assert exp_host.attributes["tls_verified"] is False
    vulns = [e for e in exp_parsed.entities if e.type == EntityType.VULNERABILITY]
    assert any("Expired TLS certificate (expired.badssl.com)" == v.value for v in vulns)
    assert any(r.predicate == EdgeType.HAS_VULNERABILITY for r in exp_parsed.relations)
    assert EntityType.VULNERABILITY in get_tool("tls_cert").produced_entity_types

    # Actual SHA-1 sig_algorithm triggers weak signature vulnerability
    weak_stdout = json.dumps(
        {
            "host": "weak.example",
            "version": "TLSv1.2",
            "verified": True,
            "expired": False,
            "sig_algorithm": "sha1WithRSAEncryption",
            "fingerprints": {"sha256": "b" * 64},
            "subject": {"commonName": "weak.example"},
            "issuer": {"commonName": "QA CA", "organizationName": "QA CA"},
            "subjectAltName": [["DNS", "weak.example"]],
        }
    )
    weak_parsed = tls_parser.parse(weak_stdout, "weak.example")
    assert any(
        e.type == EntityType.VULNERABILITY and "Weak TLS signature algorithm" in e.value
        for e in weak_parsed.entities
    )

    # Self-signed cert where subject O == issuer O keeps target org pivotable (not tls_issuer),
    # and malformed bool key_bits is ignored.
    self_signed_stdout = json.dumps(
        {
            "host": "intranet.acme.example",
            "version": "TLSv1.3",
            "verified": False,
            "expired": False,
            "key_bits": True,
            "sig_algorithm": "sha256WithRSAEncryption",
            "subject": {"commonName": "intranet.acme.example", "organizationName": "Acme Internal Corp"},
            "issuer": {"commonName": "intranet.acme.example", "organizationName": "Acme Internal Corp"},
            "subjectAltName": [["DNS", "intranet.acme.example"]],
        }
    )
    ss_parsed = tls_parser.parse(self_signed_stdout, "intranet.acme.example")
    ss_org = next(e for e in ss_parsed.entities if e.type == EntityType.ORGANIZATION)
    assert ss_org.value == "Acme Internal Corp"
    assert ss_org.metadata.get("pivotable") is not False
    assert ss_org.metadata.get("org_role") != "tls_issuer"
    ss_host = next(e for e in ss_parsed.entities if e.value == "intranet.acme.example")
    assert "tls_key_bits" not in ss_host.attributes


def test_lf23_http_headers_https_fallback_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-23: http_headers surfaces https_error when https:// fails before falling back to http://."""
    import httpx

    class _FakeResp:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code
            self.headers = {"server": "nginx", "content-type": "text/html"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def aiter_bytes(self):
            if False:
                yield b""

    class _FakeAsyncClient:
        def __init__(self, **_kw) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        def stream(self, _method: str, url: str):
            if url.startswith("https://"):
                raise httpx.HTTPError("certificate verify failed: certificate has expired")
            return _FakeResp(301)

    monkeypatch.setattr(http_builtin.httpx, "AsyncClient", _FakeAsyncClient)
    out = asyncio.run(
        http_builtin._collect_legacy_fake_httpx(
            "expired.badssl.com",
            ["https://expired.badssl.com/", "http://expired.badssl.com/"],
            5,
        )
    )
    assert out.exit_code == 0
    payload = json.loads(out.stdout)
    assert payload["https_fallback"] is True
    assert "expired" in payload["https_error"]

    parsed = http_parser.parse(out.stdout, "expired.badssl.com")
    assert any("HTTPS failed before HTTP fallback" in w for w in parsed.warnings)
    url_ent = next(e for e in parsed.entities if e.type == EntityType.URL)
    assert "expired" in url_ent.attributes["tls_fallback_error"]


def test_lf24_zero_byte_nuclei_ingest_and_ui_selector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-24: Case bridge accepts 0-byte Nuclei JSONL and Workbench UI exposes scanner hint + warning handling."""
    svc, cid = _make_signed_case(
        tmp_path,
        monkeypatch,
        case_id="case_lf24",
        target="scanme.nmap.org",
        allow_domains=["scanme.nmap.org"],
        allow_cidrs=["45.33.32.156/32"],
        profile=OperationalProfile.DEEP,
    )
    res_auto = svc.ingest_case_scan(
        cid,
        b"",
        filename="live_scanme_nuclei.jsonl",
        scanner_hint=None,
    )
    assert res_auto["scanner"] == "nuclei"
    assert res_auto["parsed_records"] == 0
    assert res_auto["idempotent_replay"] is False
    assert any("0 findings" in w for w in res_auto["warnings"])

    res_replay = svc.ingest_case_scan(
        cid,
        b"",
        filename="live_scanme_nuclei.jsonl",
        scanner_hint="nuclei",
    )
    assert res_replay["idempotent_replay"] is True

    # Whitespace-only non-empty BBOT and Nuclei streams succeed cleanly with warnings
    res_bbot_ws = svc.ingest_case_scan(
        cid,
        b"   \r\n\t ",
        filename="live_scanme_bbot.ndjson",
        scanner_hint=None,
    )
    assert res_bbot_ws["scanner"] == "bbot"
    assert res_bbot_ws["parsed_records"] == 0
    assert any("0 events" in w for w in res_bbot_ws["warnings"])

    res_bbot_hint_ws = svc.ingest_case_scan(
        cid,
        b"\n  \n",
        filename="empty_scan.txt",
        scanner_hint="bbot",
    )
    assert res_bbot_hint_ws["scanner"] == "bbot"
    assert res_bbot_hint_ws["parsed_records"] == 0

    res_nuclei_ws = svc.ingest_case_scan(
        cid,
        b"  \n ",
        filename="live_scanme_nuclei_ws.jsonl",
        scanner_hint=None,
    )
    assert res_nuclei_ws["scanner"] == "nuclei"
    assert res_nuclei_ws["parsed_records"] == 0
    assert any("0 findings" in w for w in res_nuclei_ws["warnings"])

    with pytest.raises(UnsupportedFormatError):
        svc.ingest_case_scan(cid, b"garbage random bytes", filename="bad.jsonl", scanner_hint=None)

    root = Path(__file__).resolve().parents[1]
    html = (root / "hub" / "static" / "workbench" / "index.html").read_text(encoding="utf-8")
    js = (root / "hub" / "static" / "workbench" / "app.js").read_text(encoding="utf-8")
    assert 'id="scan-import-scanner"' in html
    assert "scan-import-scanner" in js
    assert "warnings.length > 0" in js


def test_lf25_default_ledger_path_alignment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-25: default_ledger_path() points to $AI_OSINT_HUB_HOME/investigations/engagements.sqlite3."""
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path))
    assert default_ledger_path() == (tmp_path / "investigations" / "engagements.sqlite3").resolve()


def test_lf26_forced_step_past_objectives_met_and_rdap_org_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LF-26: step --action runs past objectives_met, RDAP links orgless emails, overview skips CA/registrar orgs."""
    # 1. RDAP parser non-pivotable registrar + connected abuse email
    rdap_json = json.dumps(
        {
            "target": "mozilla.org",
            "kind": "domain",
            "found": True,
            "entities": [
                {"roles": ["registrar"], "org": "MarkMonitor Inc.", "emails": []},
                {"roles": ["abuse"], "org": "", "emails": ["abusecomplaints@markmonitor.com"]},
                {"roles": ["registrant"], "org": "Mozilla Corporation", "emails": ["domains@mozilla.com"]},
            ],
            "nameservers": ["ns1-240.akam.net"],
        }
    )
    parsed = rdap_parser.parse(rdap_json, "mozilla.org")
    registrar = next(e for e in parsed.entities if e.value == "MarkMonitor Inc.")
    registrant = next(e for e in parsed.entities if e.value == "Mozilla Corporation")
    assert registrar.metadata.get("pivotable") is False
    assert registrar.metadata.get("third_party_role") == "registrar"
    assert "pivotable" not in registrant.metadata
    assert any(
        r.subject_value == "MarkMonitor Inc."
        and r.predicate == EdgeType.HAS_EMAIL
        and r.object_value == "abusecomplaints@markmonitor.com"
        for r in parsed.relations
    )

    # 2. Overview filters tls_issuer & third_party_role while retaining registrant orgs
    svc, cid = _make_signed_case(
        tmp_path,
        monkeypatch,
        case_id="case_lf26",
        target="mozilla.org",
        allow_domains=["mozilla.org"],
    )
    store = svc.engine().open_store(cid)
    try:
        now = utc_now()
        with store.transaction():
            art = EvidenceArtifact(
                artifact_id="art_lf26_1",
                investigation_id=cid,
                source_tool="rdap_lookup",
                invocation_params_hash="deadbeef" * 4,
                timestamp_utc=now,
                raw_evidence_snippet="rdap",
                raw_output_sha256="b" * 64,
                parser_version="2.0.0",
                epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                confidence=0.8,
            )
            store.add_artifact(art)
            dom = next(e for e in store.list_entities(cid) if e.type == EntityType.DOMAIN)
            for idx, (name, pred, meta) in enumerate(
                [
                    ("Google Trust Services", EdgeType.ASSOCIATED_WITH, {"org_role": "tls_issuer", "pivotable": False}),
                    ("MarkMonitor Inc.", EdgeType.REGISTERED_BY, {"third_party_role": "registrar", "pivotable": False}),
                    ("Mozilla Corporation", EdgeType.REGISTERED_BY, {}),
                ]
            ):
                ent = Entity(
                    entity_id=f"ent_org_{idx}",
                    investigation_id=cid,
                    type=EntityType.ORGANIZATION,
                    canonical_value=name.lower(),
                    display_value=name,
                    first_seen=now,
                    last_seen=now,
                    metadata=meta,
                )
                store.insert_entity(cid, ent)
                store.upsert_claim(
                    cid,
                    dom.entity_id,
                    pred.value,
                    object_id=ent.entity_id,
                    artifact_id=art.artifact_id,
                    source_tool="rdap_lookup",
                    timestamp=now,
                )
    finally:
        store.close()

    ov = svc.overview(cid)
    assert ov["subject"]["organizations"] == ["Mozilla Corporation"]

    # 3. Forced step override after objectives_met
    from hub.tools.base import EntityCandidate, ParseOutput
    from hub.tools.runtime import ToolRunResult

    class _FakeRunner:
        async def run(self, capability, params, context):
            return ToolRunResult(
                tool_id=capability.tool_id,
                entity_id=context.entity_id,
                params=params,
                status=ExecutionStatus.SUCCESS,
                stdout='{"records":[]}',
                started_at=utc_now(),
            )

    eng = InvestigationEngine(
        health_probe=lambda _cap: True,
        state_root=tmp_path / "investigations",
        runner=_FakeRunner(),
        parser_resolver=lambda _cap: (
            lambda _out, _target="": ParseOutput(
                entities=[
                    EntityCandidate(
                        type=EntityType.IP,
                        value="203.0.113.10",
                        confidence=0.8,
                        evidence="forced step result",
                    )
                ]
            )
        ),
    )
    svc_forced = InvestigationService(engine_factory=lambda: eng)
    st = eng.open_store(cid)
    try:
        from hub.models import RunStatus

        st.finish_investigation(cid, RunStatus.COMPLETED, "objectives_met")
    finally:
        st.close()

    # Unforced step stays stopped
    unforced = svc_forced.step(cid)
    assert unforced["stopped"] is True
    assert unforced["action"] is None

    # Forced step executes action act_000 past objectives_met
    status_before = svc_forced.status(cid)
    assert status_before["candidate_count"] >= 1
    forced = svc_forced.step(cid, pivot_id="act_000")
    assert forced["action"] is not None
    assert forced["iteration"] == 1
    assert forced["ledger_status"] == ExecutionStatus.SUCCESS.value
    assert forced["stopped"] is True
    assert forced["stop_reason"] == "objectives_met"
    post = svc_forced.status(cid)["investigation"]
    assert post["status"] == "completed" and post["stop_reason"] == "objectives_met"


def test_lf27_org_paren_normalization_and_tool_stat_gap() -> None:
    """LF-27: normalize_organization keeps balanced parentheticals; tool stat buttons define gap."""
    assert normalize_organization("Google LLC (Google Apps.)") == "google llc (google apps.)"
    assert normalize_person(" (Mozilla Foundation) ") == "mozilla foundation"
    assert normalize_organization("Acme, Inc.") == "acme, inc"

    root = Path(__file__).resolve().parents[1]
    css = (root / "hub" / "static" / "workbench" / "styles.css").read_text(encoding="utf-8")
    assert "gap: 8px;" in css


def test_lf28_strict_ai_osint_hub_home_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LF-28: locator/doctor/hub.web honor AI_OSINT_HUB_HOME and never touch ~/.ai_osint_hub/."""
    import importlib
    import os
    import subprocess
    import sys

    from fastapi import FastAPI

    from hub.toolchain import doctor
    from hub.tools import locator

    fake_home = tmp_path / "mock_user_home"
    fake_home.mkdir()
    isolated_hub = tmp_path / "isolated_hub_home"

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(isolated_hub))
    monkeypatch.delenv(locator.MANAGED_BIN_ENV, raising=False)
    monkeypatch.setenv("AI_OSINT_HUB_DISK_CACHE", "1")
    monkeypatch.setenv(locator.WSL_ENV, "0")

    assert locator.home_bin() == (isolated_hub / "bin").resolve()
    assert locator._disk_cache_path() == (isolated_hub / "toolchain_cache.json").resolve()

    locator.reset_cache()
    locator.save_disk_cache({"probe": {"checked_at": 1.0}})
    assert (isolated_hub / "toolchain_cache.json").is_file()
    assert not (fake_home / ".ai_osint_hub").exists()

    report = doctor.run_doctor(smoke=False)
    assert report["total"] >= 40
    assert not (fake_home / ".ai_osint_hub").exists()
    locator.reset_cache()

    # Subprocess import of hub.web must create ZERO files under fake_home OR isolated_hub
    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    env["USERPROFILE"] = str(fake_home)
    env["AI_OSINT_HUB_HOME"] = str(tmp_path / "sub_hub_home")
    env.pop(locator.MANAGED_BIN_ENV, None)
    proc = subprocess.run(
        [sys.executable, "-c", "import hub.web; assert 'app' in hub.web.__all__"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    assert not (fake_home / ".ai_osint_hub").exists()
    assert not (tmp_path / "sub_hub_home").exists()

    # Accessing lazy hub.web.app works for ASGI/uvicorn and stays inside isolated_hub
    import hub.web as hub_web

    importlib.reload(hub_web)
    lazy_app = hub_web.app
    assert isinstance(lazy_app, FastAPI)
    assert (isolated_hub / "investigations" / "engagements.sqlite3").is_file()
    assert not (fake_home / ".ai_osint_hub").exists()
