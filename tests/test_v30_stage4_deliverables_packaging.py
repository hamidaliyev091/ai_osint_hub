"""Stage 4 v3.0-alpha acceptance tests: white-label PDF/DOCX, Open-Core EE licensing & split packaging."""

from __future__ import annotations

import ast
import base64
import io
import json
import re
import sys
import tomllib
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader

from ee import licensing
from ee.reporting import BrandingConfig, load_branding, validate_logo_bytes
from hub import cli
from hub.erkg.ingestion import EvidenceIngestor
from hub.investigation.engine import InvestigationEngine
from hub.models import EntityType, OperationalProfile, RoEEnvelope, ScopeConfig, utc_now
from hub.security.roe import sign_roe
from hub.security.signing import generate_keypair
from hub.service import InvestigationService
from hub.tools.base import EntityCandidate, ParseOutput
from hub.web import create_app
from tests import support

REPO_ROOT = Path(__file__).resolve().parent.parent


def _png_bytes(width: int = 120, height: int = 40, color: tuple[int, int, int] = (30, 41, 59)) -> bytes:
    img = Image.new("RGB", (width, height), color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _jpeg_bytes(width: int = 80, height: int = 30) -> bytes:
    img = Image.new("RGB", (width, height), color=(180, 83, 9))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


def _make_signed_license_file(
    tmp_path: Path,
    *,
    features: list[str] | None = None,
    issued_delta_days: int = -1,
    expires_delta_days: int = 30,
) -> tuple[Path, str]:
    priv_pem, pub_b64, _kid = generate_keypair()
    now = datetime.now(timezone.utc)
    signed = licensing.sign_license(
        {
            "license_id": "lic-pilot-001",
            "licensee": "Apex Offensive Security LLP",
            "tier": "consultancy",
            "features": features if features is not None else ["white_label_pdf", "white_label_docx"],
            "issued_at": (now + timedelta(days=issued_delta_days)).isoformat(),
            "expires_at": (now + timedelta(days=expires_delta_days)).isoformat(),
        },
        priv_pem,
    )
    lic_path = tmp_path / "ee_license.json"
    lic_path.write_text(signed.model_dump_json(indent=2), encoding="utf-8")
    return lic_path, pub_b64


def _seed_consultancy_case(tmp_hub_home: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[InvestigationService, str, dict[str, str]]:
    svc = InvestigationService(
        engine_factory=lambda: InvestigationEngine(
            health_probe=lambda cap: False,
            state_root=tmp_hub_home / "investigations",
        )
    )
    priv_pem, pub_b64, _kid = generate_keypair()
    monkeypatch.setenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", pub_b64)
    now = datetime.now(timezone.utc)
    roe = sign_roe(
        RoEEnvelope(
            roe_id="roe_pilot_2026_01",
            client_name="Meridian Financial Corp",
            engagement_id="ENG-2026-Q4-09",
            sow_reference_sha256="a" * 64,
            approved_by="CISO Office",
            issued_at=now.isoformat(),
            valid_from=(now - timedelta(hours=1)).isoformat(),
            valid_until=(now + timedelta(days=7)).isoformat(),
            profile_cap=OperationalProfile.DEEP,
            allow_domains=["example.com"],
        ),
        priv_pem,
    )
    created = svc.create(
        "example.com",
        overrides={
            "target_id": "case_stage4_ee",
            "scope": ScopeConfig(
                profile=OperationalProfile.DEEP,
                allow_domains=["example.com"],
                roe=roe,
            ).model_dump(mode="json"),
        },
    )
    tid = created["target_id"]
    store = svc._open_store(tid)
    try:
        a1 = support.artifact(store, "nuclei_scan", suffix="n1", investigation_id=tid)
        a2 = support.artifact(store, "cve_enrich", suffix="c2", investigation_id=tid)
        a3 = support.artifact(store, "subdomain_takeover", suffix="t3", investigation_id=tid)
        a4 = support.artifact(store, "doc_metadata", suffix="d4", investigation_id=tid)
        ing = EvidenceIngestor(store)

        ing.ingest(
            tid,
            ParseOutput(entities=[
                EntityCandidate(
                    type=EntityType.VULNERABILITY,
                    value="CVE-2024-99999",
                    confidence=0.95,
                    attributes={"severity": "critical", "cisa_kev": "true", "epss_score": "0.9412", "cvss_v3": "9.8", "due_date": "2026-07-01"},
                    evidence="Active KEV vulnerability on api.example.com",
                ),
            ]),
            artifact_id=a1,
            tool_id="nuclei_scan",
            accepted_types=[EntityType.VULNERABILITY],
            timestamp=utc_now(),
        )
        ing.ingest(
            tid,
            ParseOutput(entities=[
                EntityCandidate(
                    type=EntityType.VULNERABILITY,
                    value="CVE-2024-99999",
                    confidence=0.95,
                    attributes={"cve": "CVE-2024-99999", "cvss_v3": "9.8", "epss_score": "0.9412", "cisa_kev": "true", "due_date": "2026-07-01"},
                ),
            ]),
            artifact_id=a2,
            tool_id="cve_enrich",
            accepted_types=[EntityType.VULNERABILITY],
            timestamp=utc_now(),
        )
        ing.ingest(
            tid,
            ParseOutput(entities=[
                EntityCandidate(
                    type=EntityType.VULNERABILITY,
                    value="Subdomain Takeover (github_pages): legacy.example.com",
                    confidence=0.90,
                    attributes={"takeover": "true", "severity": "high"},
                ),
            ]),
            artifact_id=a3,
            tool_id="subdomain_takeover",
            accepted_types=[EntityType.VULNERABILITY],
            timestamp=utc_now(),
        )
        # Sensitive PII & secret fixtures for --redact-pii verification.
        ing.ingest(
            tid,
            ParseOutput(entities=[
                EntityCandidate(type=EntityType.PERSON, value="Jane Victim", evidence="Leaked author Jane Victim"),
                EntityCandidate(type=EntityType.EMAIL, value="jane.victim@example.com", evidence="Author contact jane.victim@example.com +1-555-867-5309"),
                EntityCandidate(type=EntityType.PHONE, value="+1-555-867-5309", evidence="Helpdesk +1-555-867-5309"),
            ]),
            artifact_id=a4,
            tool_id="doc_metadata",
            accepted_types=[EntityType.PERSON, EntityType.EMAIL, EntityType.PHONE],
            timestamp=utc_now(),
        )
        support.entity(
            store,
            EntityType.HASH,
            "c" * 64,
            investigation_id=tid,
            artifact_id=a4,
            metadata={"media_asset": True, "filename": "hq.jpg", "sha256": "c" * 64, "gps": {"coords": "40.7128, -74.0060"}, "ocr_text": "token ghp_SecretTokenValue1234567890"},
        )
        ids = {"roe_id": roe.roe_id, "a1": a1, "a2": a2, "a3": a3, "a4": a4, "pub": pub_b64}
    finally:
        store.close()
    return svc, tid, ids


class TestOpenCoreImportAndIsolation:
    def test_ast_zero_hard_ee_imports_in_hub(self):
        offenders: list[str] = []
        for py_file in sorted((REPO_ROOT / "hub").rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "ee" or alias.name.startswith("ee."):
                            offenders.append(f"{py_file}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "ee" or mod.startswith("ee."):
                        offenders.append(f"{py_file}: from {mod} import ...")
        assert offenders == []

    def test_core_works_and_ee_fails_closed_when_ee_unavailable(self, tmp_hub_home: Path, monkeypatch):
        svc, tid, _ids = _seed_consultancy_case(tmp_hub_home, monkeypatch)
        monkeypatch.setitem(sys.modules, "ee", None)
        monkeypatch.setitem(sys.modules, "ee.reporting", None)
        monkeypatch.setitem(sys.modules, "ee.licensing", None)

        for fmt in ("md", "json", "html"):
            res = svc.report(tid, fmt=fmt)
            assert res["status"] == "complete"
            assert res["content"]

        pdf_err = svc.report(tid, fmt="pdf")
        assert pdf_err["status"] == "error"
        assert pdf_err["http_status"] == 501
        assert pdf_err["code"] == "ee_required"

        docx_err = svc.report(tid, fmt="docx")
        assert docx_err["status"] == "error"
        assert docx_err["http_status"] == 501

        app = create_app(svc)
        with TestClient(app) as client:
            resp = client.post(f"/api/investigations/{tid}/report/export", json={"format": "pdf"})
            assert resp.status_code == 501


class TestEELicensingAndBranding:
    def test_offline_ed25519_licensing_fail_closed(self, tmp_path: Path, tmp_hub_home: Path, monkeypatch):
        monkeypatch.delenv("AI_OSINT_HUB_EE_LICENSE", raising=False)
        monkeypatch.delenv("AI_OSINT_HUB_EE_LICENSE_FILE", raising=False)
        monkeypatch.delenv("AI_OSINT_HUB_EE_PUBLIC_KEY", raising=False)

        missing_status = licensing.verify_license()
        assert missing_status.valid is False
        assert missing_status.mode == "community"
        with pytest.raises(licensing.LicenseError):
            licensing.require_feature("white_label_pdf")

        lic_path, pub_b64 = _make_signed_license_file(tmp_path)
        monkeypatch.setenv("AI_OSINT_HUB_EE_PUBLIC_KEY", pub_b64)
        assert licensing.verify_license(lic_path).valid is False
        ok_status = licensing.verify_license(lic_path, public_key=pub_b64)
        assert ok_status.valid is True
        assert ok_status.mode == "ee"
        assert ok_status.licensee == "Apex Offensive Security LLP"

        # Tamper claim
        tampered = json.loads(lic_path.read_text(encoding="utf-8"))
        tampered["payload"]["licensee"] = "Attacker Corp"
        bad_file = tmp_path / "tampered.json"
        bad_file.write_text(json.dumps(tampered), encoding="utf-8")
        assert licensing.verify_license(bad_file, public_key=pub_b64).valid is False

        # Wrong pinned key
        _p2, other_pub, _k2 = generate_keypair()
        assert licensing.verify_license(lic_path, public_key=other_pub).valid is False

        # Expired & not-yet-valid
        exp_path, exp_pub = _make_signed_license_file(tmp_path, issued_delta_days=-10, expires_delta_days=-1)
        assert licensing.verify_license(exp_path, public_key=exp_pub).valid is False

        future_path, fut_pub = _make_signed_license_file(tmp_path, issued_delta_days=5, expires_delta_days=30)
        assert licensing.verify_license(future_path, public_key=fut_pub).valid is False

        # Missing entitled feature
        limited_path, lim_pub = _make_signed_license_file(tmp_path, features=["white_label_pdf"])
        with pytest.raises(licensing.LicenseError):
            licensing.require_feature("white_label_docx", license_path=limited_path, public_key=lim_pub)

    def test_branding_and_pillow_logo_validation(self, tmp_path: Path):
        clean_png, fmt, dims = validate_logo_bytes(_png_bytes())
        assert fmt == "PNG" and dims == (120, 40) and clean_png.startswith(b"\x89PNG")

        clean_jpg_png, fmt2, dims2 = validate_logo_bytes(_jpeg_bytes())
        assert fmt2 == "PNG" and dims2 == (80, 30) and clean_jpg_png.startswith(b"\x89PNG")

        with pytest.raises(ValueError, match="SVG"):
            validate_logo_bytes(b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
        with pytest.raises(ValueError):
            validate_logo_bytes(b"<?xml version='1.0'?><svg/>")
        with pytest.raises(ValueError):
            validate_logo_bytes(b"not-an-image")
        with pytest.raises(ValueError):
            validate_logo_bytes(b"A" * (2 * 1024 * 1024 + 10))
        with pytest.raises(ValueError):
            BrandingConfig(primary_color="javascript:alert(1)")

        logo_file = tmp_path / "logo.png"
        logo_file.write_bytes(_png_bytes())
        cfg_yaml = tmp_path / "branding.yaml"
        cfg_yaml.write_text(
            yaml.safe_dump({
                "agency_name": "RedTeam Guild",
                "client_name": "Meridian Financial",
                "assessor_name": "Alex Principal",
                "tlp": "TLP:AMBER+STRICT",
                "logo_path": "logo.png",
            }),
            encoding="utf-8",
        )
        loaded = load_branding(cfg_yaml)
        assert loaded.agency_name == "RedTeam Guild"
        assert loaded.tlp == "TLP:AMBER+STRICT"


class TestEEWhiteLabelPdfDocxAndSurfaces:
    def test_branded_pdf_docx_redaction_cli_and_rest(self, tmp_path: Path, tmp_hub_home: Path, monkeypatch, capsys):
        Document = pytest.importorskip("docx").Document
        pytest.importorskip("reportlab")
        from ee.reporting import render_docx, render_pdf

        svc, tid, ids = _seed_consultancy_case(tmp_hub_home, monkeypatch)
        lic_path, pub_b64 = _make_signed_license_file(tmp_path)
        monkeypatch.setenv("AI_OSINT_HUB_EE_LICENSE", str(lic_path))
        monkeypatch.setattr("ee.licensing.DEFAULT_EE_PUBLIC_KEY_B64", pub_b64)

        logo_b64 = base64.b64encode(_png_bytes(100, 36)).decode("ascii")
        branding_dict = {
            "agency_name": "Vanguard Offensive Security",
            "client_name": "Meridian Financial Corp",
            "assessor_name": "J. Vance, OSCP",
            "engagement_id": "ENG-2026-Q4-09",
            "sow_reference": "SOW-2026-991",
            "tlp": "TLP:AMBER",
            "confidentiality_footer": "CONFIDENTIAL - Vanguard Offensive Security",
            "primary_color": "#1E293B",
            "accent_color": "#B45309",
            "logo_base64": logo_b64,
        }
        branding_file = tmp_path / "branding.yaml"
        branding_file.write_text(yaml.safe_dump(branding_dict), encoding="utf-8")

        store = svc._open_store(tid)
        try:
            from hub.reporting import build_dossier

            dossier = build_dossier(store, tid)
        finally:
            store.close()

        # 1. PDF unredacted assertions
        pdf_bytes = render_pdf(dossier, branding=branding_dict, redact_pii=False)
        assert pdf_bytes.startswith(b"%PDF-")
        pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf_bytes)).pages)
        for needle in (
            "Vanguard Offensive Security",
            "Meridian Financial Corp",
            "J. Vance, OSCP",
            "TLP:AMBER",
            "SOW-2026-991",
            ids["roe_id"],
            "CVE-2024-99999",
            "0.9412",
            "kev_high_epss_exposed",
            ids["a1"],
        ):
            assert needle in pdf_text, f"Missing {needle!r} in PDF text"

        # 2. Editable DOCX assertions (native headings, table header repeat, zero frames, logo embedded)
        docx_bytes = render_docx(dossier, branding=branding_dict, redact_pii=False)
        assert docx_bytes.startswith(b"PK")
        with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
            doc_xml = zf.read("word/document.xml").decode("utf-8", errors="replace")
            header_xml = "".join(
                zf.read(n).decode("utf-8", errors="replace")
                for n in zf.namelist()
                if n.startswith("word/header") or n.startswith("word/footer")
            )
            assert "w:tblHeader" in doc_xml
            assert "w:framePr" not in doc_xml
            assert any(n.startswith("word/media/") for n in zf.namelist())
        parsed_doc = Document(io.BytesIO(docx_bytes))
        style_names = {p.style.name for p in parsed_doc.paragraphs if p.style}
        assert "Heading 1" in style_names and "Heading 2" in style_names
        assert len(parsed_doc.inline_shapes) >= 1
        all_docx_text = "\n".join([
            *(p.text for p in parsed_doc.paragraphs),
            *(c.text for tbl in parsed_doc.tables for row in tbl.rows for c in row.cells),
            header_xml,
        ])
        for needle in (
            "Vanguard Offensive Security",
            "Meridian Financial Corp",
            "TLP:AMBER",
            ids["roe_id"],
            "CVE-2024-99999",
            ids["a1"],
        ):
            assert needle in all_docx_text, f"Missing {needle!r} in DOCX content"

        # 3. --redact-pii PDF & DOCX via CLI and REST API
        pdf_out = tmp_path / "redacted.pdf"
        assert cli.main(["report", tid, "--format", "pdf", "--branding", str(branding_file), "--redact-pii", "--out", str(pdf_out)]) == 0
        _ = capsys.readouterr()
        redacted_pdf_txt = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf_out.read_bytes())).pages)

        docx_out = tmp_path / "redacted.docx"
        assert cli.main(["report", tid, "--format", "docx", "--branding", str(branding_file), "--redact-pii", "--out", str(docx_out)]) == 0
        _ = capsys.readouterr()
        with zipfile.ZipFile(io.BytesIO(docx_out.read_bytes())) as zf:
            redacted_docx_txt = zf.read("word/document.xml").decode("utf-8", errors="replace")

        for secret_or_pii in ("jane.victim@example.com", "555-867-5309", "Jane Victim", "40.7128", "ghp_SecretTokenValue1234567890"):
            assert secret_or_pii not in redacted_pdf_txt
            assert secret_or_pii not in redacted_pdf_txt.replace("\n", "")
            assert secret_or_pii not in redacted_docx_txt
        assert ids["roe_id"] in redacted_pdf_txt
        assert ids["roe_id"] in redacted_docx_txt
        # Raw artifact ID must be remapped to an opaque art_<hex> token under --redact-pii
        assert ids["a1"] not in redacted_pdf_txt.replace("\n", "")
        assert ids["a1"] not in redacted_docx_txt
        assert re.search(r"art_[0-9a-f]{16}", redacted_pdf_txt.replace("\n", ""))
        assert re.search(r"\bart_[0-9a-f]{16}\b", redacted_docx_txt)
        assert "best-effort and requires human review" in re.sub(r"\s+", " ", redacted_pdf_txt.lower())
        assert "best-effort and requires human review" in re.sub(r"\s+", " ", redacted_docx_txt.lower())

        app = create_app(svc)
        with TestClient(app) as client:
            r_pdf = client.post(
                f"/api/investigations/{tid}/report/export",
                json={"format": "pdf", "redact_pii": True, "branding": branding_dict},
            )
            assert r_pdf.status_code == 200, r_pdf.text
            assert r_pdf.headers["content-type"].startswith("application/pdf")
            assert r_pdf.content.startswith(b"%PDF-")

            r_docx = client.post(
                f"/api/investigations/{tid}/report/export",
                json={"format": "docx", "redact_pii": True, "branding": branding_dict},
            )
            assert r_docx.status_code == 200, r_docx.text
            assert "wordprocessingml.document" in r_docx.headers["content-type"]
            assert r_docx.content.startswith(b"PK")

            # Removing EE license returns clean HTTP 402.
            monkeypatch.delenv("AI_OSINT_HUB_EE_LICENSE", raising=False)
            r_unlic = client.post(
                f"/api/investigations/{tid}/report/export",
                json={"format": "pdf"},
            )
            assert r_unlic.status_code == 402
            assert cli.main(["report", tid, "--format", "pdf", "--out", str(tmp_path / "fail.pdf")]) == 1


class TestOpenCoreLicensingContainersAndCI:
    def test_license_notice_pyproject_and_dockerfiles_clean(self):
        lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assert "Apache License" in lic and "Version 2.0" in lic
        notice = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
        assert "Apache License, Version 2.0" in notice and "ee/" in notice
        third_party = (REPO_ROOT / "THIRD_PARTY_LICENSES.md").read_text(encoding="utf-8")
        assert "NPSL" in third_party and "Dockerfile.community-oss" in third_party
        assert (REPO_ROOT / "ee" / "LICENSE-COMMERCIAL.md").is_file()

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        assert pyproject["project"]["version"] == "3.0.0a5.dev0"
        assert pyproject["project"]["license"] == "Apache-2.0"
        assert pyproject["project"]["license-files"] == ["LICENSE", "NOTICE"]
        extras = pyproject["project"]["optional-dependencies"]
        for renderer in ("python-docx", "reportlab"):
            assert any(dep.startswith(renderer) for dep in extras["ee"])
            assert not any(dep.startswith(renderer) for dep in extras["dev"] + pyproject["project"]["dependencies"])
        assert pyproject["tool"]["setuptools"]["packages"]["find"]["include"] == ["hub*"]

        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        for stage in ("AS core", "AS recon", "AS ee"):
            assert stage in dockerfile
        assert "USER 10001:10001" in dockerfile
        for binary in ("subfinder", "nuclei", "ffuf", "amass", "gitleaks"):
            assert "SHA256=" in dockerfile and binary in dockerfile
        for copyleft in ("nmap", "whatweb", "hydra", "theHarvester", "holehe", "ghunt"):
            # Only mentioned in explanatory comments, never installed in Dockerfile commands.
            install_lines = "\n".join(line for line in dockerfile.splitlines() if not line.lstrip().startswith("#"))
            assert copyleft not in install_lines, f"Copyleft tool {copyleft!r} leaked into commercial Dockerfile"

        oss_dockerfile = (REPO_ROOT / "Dockerfile.community-oss").read_text(encoding="utf-8")
        assert "nmap" in oss_dockerfile and "whatweb" in oss_dockerfile and "USER 10001:10001" in oss_dockerfile
        assert "COPY ee" not in oss_dockerfile

        compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        assert "--unsafe-no-auth" not in compose_text
        compose = yaml.safe_load(compose_text)
        for svc_name in ("hub-core", "hub-recon", "hub-ee", "hub-community-oss"):
            assert svc_name in compose["services"]
            assert "AI_OSINT_HUB_API_TOKEN" in json.dumps(compose["services"][svc_name]["environment"])

        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for check_kw in ("ast", "Apache-2.0", "bandit", "cyclonedx", "trivy", "nmap whatweb hydra"):
            assert check_kw in ci_text
        uses_lines = [line.strip() for line in ci_text.splitlines() if "uses:" in line]
        assert uses_lines
        for uline in uses_lines:
            assert re.search(r"uses:\s+[^@]+@[0-9a-f]{40}\b", uline), (
                f"GitHub Action must be pinned to a full 40-char commit SHA: {uline}"
            )

    def test_cross_surface_version_consistency(self):
        import ee
        import hub

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        expected = pyproject["project"]["version"]
        assert expected == "3.0.0a5.dev0"
        assert hub.__version__ == expected
        assert ee.EE_VERSION == expected

        mcp_text = (REPO_ROOT / "hub" / "mcp_server.py").read_text(encoding="utf-8")
        mcp_match = re.search(
            r'appInfo:\s*\{\s*name:\s*"AI OSINT Hub Workbench",\s*version:\s*"([^"]+)"\s*\}',
            mcp_text,
        )
        assert mcp_match is not None, "Missing appInfo version in hub/mcp_server.py"
        assert mcp_match.group(1) == expected

        ps1_text = (REPO_ROOT / "scripts" / "launch.ps1").read_text(encoding="utf-8")
        ps1_match = re.search(r"Launching v([^\s]+) Web Workbench", ps1_text)
        assert ps1_match is not None, "Missing version banner in scripts/launch.ps1"
        assert ps1_match.group(1) == expected
        assert "-ge 11" in ps1_text and "Python 3.10+" not in ps1_text

        sh_text = (REPO_ROOT / "scripts" / "launch.sh").read_text(encoding="utf-8")
        sh_match = re.search(r"Launching v([^\s]+) Web Workbench", sh_text)
        assert sh_match is not None, "Missing version banner in scripts/launch.sh"
        assert sh_match.group(1) == expected
        assert "(3, 11)" in sh_text and "Python 3.10+" not in sh_text


def test_public_release_instructions():
    metadata = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert metadata["project"]["version"] in (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    docs = REPO_ROOT / "docs"
    private_note = "competitive_" + "commercial_audit.md"
    assert not (docs / private_note).exists()
    assert private_note not in (docs / "v3_0_alpha_plan.md").read_text(encoding="utf-8")
    quickstart = (REPO_ROOT / "README.md").read_text(encoding="utf-8").split("### 1. Install", 1)[1]
    for section in quickstart.split("### ")[:4]:
        assert "```bash" in section and "```powershell" in section
        for snippet in section.split("```bash")[1:]:
            assert "Activate.ps1" not in snippet.split("```")[0]
            assert "$env:" not in snippet.split("```")[0]
