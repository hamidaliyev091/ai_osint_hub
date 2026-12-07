"""Stage 5 v2.2.0 tests: bundle redaction/media validation, modular API security/CSRF/auth, CLI & MCP parity."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
from PIL.TiffImagePlugin import IFDRational

from hub import cli, credentials, mcp_server
from hub.bundle import export_case_bundle, import_case_bundle
from hub.erkg.ingestion import EvidenceIngestor
from hub.investigation.engine import InvestigationEngine
from hub.models import EntityType, EpistemicStatus, EvidenceArtifact, param_hash, short_id
from hub.security.redaction import clear_secrets, register_secret
from hub.service import InvestigationService
from hub.tools.base import EntityCandidate, ParseOutput
from hub.web import WORKBENCH_HTML, create_app


def _make_exif_png(artist: str = "Alice Photographer") -> bytes:
    img = Image.new("RGB", (48, 48), (120, 160, 200))
    exif = Image.Exif()
    exif[0x010F] = "Leica"
    exif[0x013B] = artist
    exif[0x8825] = {
        1: "N",
        2: (IFDRational(51, 1), IFDRational(30, 1), IFDRational(26, 1)),
        3: "W",
        4: (IFDRational(0, 1), IFDRational(7, 1), IFDRational(39, 1)),
    }
    buf = io.BytesIO()
    img.save(buf, format="PNG", exif=exif.tobytes())
    return buf.getvalue()


def _offline_service(tmp_path: Path) -> InvestigationService:
    return InvestigationService(
        engine_factory=lambda: InvestigationEngine(
            health_probe=lambda cap: False,
            state_root=tmp_path / "investigations",
        )
    )


class TestBundleRedactionAndValidation:
    def test_redact_pii_scrubs_person_gps_and_controls_media(self, tmp_path: Path, tmp_hub_home: Path):
        clear_secrets()
        register_secret("tok-secret-v22", "tok")
        try:
            service = _offline_service(tmp_path)
            created = service.create(
                "",
                structured_seeds={
                    "name": "Morgan Vance",
                    "emails": ["morgan.vance@example.org"],
                    "phones": ["+1-202-555-0199"],
                },
            )
            tid = created["target_id"]
            service.rename_investigation(tid, "Case for Morgan Vance")
            exif_png = _make_exif_png(artist="Morgan Vance Camera")
            up = service.upload_visual(tid, "evidence.png", exif_png, source_label="scene")
            assert up["status"] == "ok"

            raw_dir = tmp_path / "investigations" / tid / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "note.txt").write_text(
                "Observed Morgan Vance (morgan.vance@example.org) with tok-secret-v22\n",
                encoding="utf-8",
            )

            # Seed a contradiction whose resolution_note contains PII + secret token.
            store = service._open_store(tid)
            try:
                c1 = EvidenceArtifact(
                    artifact_id=short_id("art", tid, "c1", "x"),
                    investigation_id=tid,
                    source_tool="c1",
                    invocation_params_hash=param_hash("c1", {"a": 1}),
                    timestamp_utc="2026-12-07T00:00:00Z",
                    raw_evidence_snippet="1990",
                    raw_output_sha256="a" * 64,
                    parser_version="2.2",
                    epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                    confidence=0.65,
                    stdout_bytes=4,
                )
                c2 = EvidenceArtifact(
                    artifact_id=short_id("art", tid, "c2", "x"),
                    investigation_id=tid,
                    source_tool="c2",
                    invocation_params_hash=param_hash("c2", {"a": 2}),
                    timestamp_utc="2026-12-07T00:01:00Z",
                    raw_evidence_snippet="1992",
                    raw_output_sha256="b" * 64,
                    parser_version="2.2",
                    epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                    confidence=0.65,
                    stdout_bytes=4,
                )
                with store.transaction():
                    store.add_artifact(c1)
                    store.add_artifact(c2)
                    EvidenceIngestor(store).ingest(
                        tid,
                        ParseOutput(entities=[EntityCandidate(type=EntityType.PERSON, value="Morgan Vance", attributes={"birth_year": "1990"}, evidence="A")]),
                        artifact_id=c1.artifact_id,
                        tool_id="c1",
                        accepted_types=[],
                        timestamp="2026-12-07T00:00:00Z",
                    )
                    EvidenceIngestor(store).ingest(
                        tid,
                        ParseOutput(entities=[EntityCandidate(type=EntityType.PERSON, value="Morgan Vance", attributes={"birth_year": "1992"}, evidence="B")]),
                        artifact_id=c2.artifact_id,
                        tool_id="c2",
                        accepted_types=[],
                        timestamp="2026-12-07T00:01:00Z",
                    )
                cons = store.list_contradictions(tid)
                assert cons
                cid = cons[0].contradiction_id
                win = cons[0].claim_a
            finally:
                store.close()

            service.resolve_contradiction(
                tid,
                cid,
                winning_claim_id=win,
                note="Confirmed Morgan Vance at morgan.vance@example.org with tok-secret-v22",
            )

            # 1. Default redacted export omits media & scrubs PII in temp copy only.
            red_zip, red_manifest = service.export_bundle(tid, redact_pii=True)
            assert red_manifest["redacted"] is True
            assert red_manifest["omitted_media_count"] >= 1
            with zipfile.ZipFile(io.BytesIO(red_zip), "r") as zf:
                assert not [n for n in zf.namelist() if n.startswith("media/")]
                raw_note = zf.read("raw/note.txt").decode("utf-8")
                assert "Morgan Vance" not in raw_note
                assert "morgan.vance@example.org" not in raw_note
                assert "tok-secret-v22" not in raw_note
                assert "[REDACTED:PERSON]" in raw_note

            imp = import_case_bundle(tmp_path, red_zip, new_target_id="case_redacted_copy")
            assert imp["status"] == "ok"
            red_db = tmp_path / "investigations" / "case_redacted_copy" / "erkg.sqlite3"
            conn = sqlite3.connect(str(red_db))
            try:
                entities_dump = json.dumps(conn.execute("SELECT type, canonical_value, display_value FROM entities").fetchall())
                inv_dump = json.dumps(conn.execute("SELECT raw_input, title FROM investigations").fetchall())
                con_dump = json.dumps(conn.execute("SELECT resolution_note FROM contradictions").fetchall())
                assert "Morgan Vance" not in entities_dump
                assert "morgan.vance@example.org" not in entities_dump
                assert "51.50" not in entities_dump
                assert "Morgan Vance" not in inv_dump
                assert "Morgan Vance" not in con_dump
                assert "morgan.vance@example.org" not in con_dump
                assert "tok-secret-v22" not in con_dump
                assert "[REDACTED:PERSON]" in con_dump
                assert "[REDACTED:EMAIL]" in con_dump
                assert "[REDACTED:PERSON]" in entities_dump
                assert "[REDACTED:LOCATION]" in entities_dump
            finally:
                conn.close()

            # Live DB must remain intact/unmutated.
            live_entities = json.dumps(service.graph(tid, view="entities"))
            assert "Morgan Vance" in live_entities

            # 2. keep_stripped_media=True keeps Pillow-reencoded image with EXIF stripped.
            kept_zip, kept_manifest = service.export_bundle(
                tid, redact_pii=True, keep_stripped_media=True
            )
            assert kept_manifest["stripped_media_count"] >= 1
            with zipfile.ZipFile(io.BytesIO(kept_zip), "r") as zf:
                media_names = [n for n in zf.namelist() if n.startswith("media/")]
                assert len(media_names) == 1
                stripped = zf.read(media_names[0])
                assert b"Morgan Vance Camera" not in stripped
                assert b"Leica" not in stripped

            # 3. Importing a bundle containing corrupt or SVG-spoofed media/ file must fail.
            raw_zip, _ = export_case_bundle(tmp_path, tid, redact_pii=False)
            evil_buf = io.BytesIO()
            svg_payload = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
            with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zin, zipfile.ZipFile(evil_buf, "w") as zout:
                manifest = json.loads(zin.read("manifest.json").decode("utf-8"))
                for item in zin.infolist():
                    if item.filename != "manifest.json":
                        zout.writestr(item.filename, zin.read(item.filename))
                zout.writestr("media/fake.png", svg_payload)
                manifest["files"]["media/fake.png"] = {
                    "sha256": hashlib.sha256(svg_payload).hexdigest(),
                    "size": len(svg_payload),
                }
                zout.writestr("manifest.json", json.dumps(manifest))
            try:
                import_case_bundle(tmp_path, evil_buf.getvalue(), new_target_id="case_bad_media")
                raise AssertionError("Expected ValueError for spoofed SVG in media/")
            except ValueError as exc:
                assert "Invalid media image" in str(exc) or "Unsupported" in str(exc) or "SVG" in str(exc)
        finally:
            clear_secrets()


class TestWebSecurityMiddlewareAndLifecycleRoutes:
    def test_security_headers_csrf_auth_and_doctor_gate(
        self, tmp_path: Path, tmp_hub_home: Path, monkeypatch
    ):
        svc = _offline_service(tmp_path)
        app = create_app(svc)
        with TestClient(app) as client:
            home = client.get("/")
            assert home.status_code == 200
            assert home.headers.get("X-Content-Type-Options") == "nosniff"
            assert home.headers.get("X-Frame-Options") == "DENY"
            assert home.headers.get("Referrer-Policy") == "no-referrer"
            assert "Content-Security-Policy" in home.headers

            # CSRF check: exact (scheme, host, port) matching for Origin vs Host.
            allowed_headers = [
                {"Origin": "http://testserver"},
                {"Origin": "http://testserver:80"},
                {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000"},
                {"Host": "[::1]:8000", "Origin": "http://[::1]:8000"},
            ]
            for hdrs in allowed_headers:
                ok_csrf = client.post("/api/doctor", json={"provision": False}, headers=hdrs)
                assert ok_csrf.status_code == 200, (hdrs, ok_csrf.text)

            blocked_headers = [
                {"Origin": "https://evil.example"},
                {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:9999"},
                {"Host": "[::1]:8000", "Origin": "http://[::1]:9000"},
                {"Host": "127.0.0.1:8000", "Origin": "https://127.0.0.1:8000"},
                {"Origin": "https://testserver"},
                {"Host": "127.0.0.1:8000", "Origin": "http://localhost:8000"},
                {"Host": "127.0.0.1:8000", "Origin": "null"},
                {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:99999"},
                {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000/path"},
            ]
            for hdrs in blocked_headers:
                csrf = client.post("/api/doctor", json={"provision": False}, headers=hdrs)
                assert csrf.status_code == 403, (hdrs, csrf.text)

            # Doctor provision=True blocked by default, provision=False allowed.
            doc_ok = client.post("/api/doctor", json={"provision": False})
            assert doc_ok.status_code == 200
            doc_denied = client.post("/api/doctor", json={"provision": True})
            assert doc_denied.status_code == 403

            # Bearer auth enforcement when AI_OSINT_HUB_API_TOKEN is set.
            monkeypatch.setenv("AI_OSINT_HUB_API_TOKEN", "v22-bearer-secret")
            unauth = client.get("/api/tools")
            assert unauth.status_code == 401
            bad_tok = client.get("/api/tools", headers={"Authorization": "Bearer wrong"})
            assert bad_tok.status_code == 401
            ok_tok = client.get("/api/tools", headers={"Authorization": "Bearer v22-bearer-secret"})
            assert ok_tok.status_code == 200
            hz = client.get("/healthz")
            assert hz.status_code == 200 and hz.json()["status"] == "ok"
            assert "/" in home.text or "WORKBENCH" in WORKBENCH_HTML
            monkeypatch.delenv("AI_OSINT_HUB_API_TOKEN", raising=False)

    def test_case_lifecycle_contradiction_credentials_and_reverse_consent(
        self, tmp_path: Path, tmp_hub_home: Path
    ):
        svc = _offline_service(tmp_path)
        app = create_app(svc)
        img_bytes = _make_exif_png(artist="Photo Seed")
        b64_img = base64.b64encode(img_bytes).decode("ascii")

        with TestClient(app) as client:
            # Create with profile + default_region + base64 seed_images.
            created = client.post(
                "/api/investigations",
                json={
                    "raw_input": "0501234567",
                    "profile": "passive",
                    "default_region": "AZ",
                    "seed_images": [{"filename": "seed.png", "data_base64": b64_img}],
                    "wait": True,
                },
            )
            assert created.status_code == 200, created.text
            tid = created.json()["target_id"]
            detail = client.get(f"/api/investigations/{tid}").json()
            assert detail["investigation"]["config"]["scope"]["profile"] == "passive"
            assert detail["investigation"]["config"]["default_region"] == "AZ"

            # Rename title.
            renamed = client.patch(f"/api/investigations/{tid}", json={"title": "Case Alpha"})
            assert renamed.status_code == 200
            assert renamed.json()["title"] == "Case Alpha"

            # Seed a contradiction and resolve it via API.
            store = svc._open_store(tid)
            try:
                a1 = EvidenceArtifact(
                    artifact_id=short_id("art", tid, "t1", "x"),
                    investigation_id=tid,
                    source_tool="t1",
                    invocation_params_hash=param_hash("t1", {"a": 1}),
                    timestamp_utc="2026-12-07T00:00:00Z",
                    raw_evidence_snippet="Baku",
                    raw_output_sha256="1" * 64,
                    parser_version="2.2",
                    epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                    confidence=0.65,
                    stdout_bytes=4,
                )
                a2 = EvidenceArtifact(
                    artifact_id=short_id("art", tid, "t2", "x"),
                    investigation_id=tid,
                    source_tool="t2",
                    invocation_params_hash=param_hash("t2", {"a": 2}),
                    timestamp_utc="2026-12-07T00:01:00Z",
                    raw_evidence_snippet="Ganja",
                    raw_output_sha256="2" * 64,
                    parser_version="2.2",
                    epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                    confidence=0.65,
                    stdout_bytes=5,
                )
                with store.transaction():
                    store.add_artifact(a1)
                    store.add_artifact(a2)
                    EvidenceIngestor(store).ingest(
                        tid,
                        ParseOutput(entities=[EntityCandidate(type=EntityType.PERSON, value="Jane Doe", attributes={"birth_year": "1990"}, evidence="A")]),
                        artifact_id=a1.artifact_id,
                        tool_id="t1",
                        accepted_types=[],
                        timestamp="2026-12-07T00:00:00Z",
                    )
                    EvidenceIngestor(store).ingest(
                        tid,
                        ParseOutput(entities=[EntityCandidate(type=EntityType.PERSON, value="Jane Doe", attributes={"birth_year": "1992"}, evidence="B")]),
                        artifact_id=a2.artifact_id,
                        tool_id="t2",
                        accepted_types=[],
                        timestamp="2026-12-07T00:01:00Z",
                    )
                cons = store.list_contradictions(tid)
                assert cons
                cid = cons[0].contradiction_id
                win = cons[0].claim_a
            finally:
                store.close()

            res_con = client.post(
                f"/api/investigations/{tid}/contradictions/{cid}/resolve",
                json={"winning_claim_id": win, "note": "Verified doc"},
            )
            assert res_con.status_code == 200
            assert res_con.json()["contradiction"]["resolved"] is True

            # Reverse search route requires explicit consent.
            vis_list = client.get(f"/api/investigations/{tid}/visuals").json()
            fname = vis_list["items"][0]["filename"]
            rev_denied = client.post(
                f"/api/investigations/{tid}/visuals/reverse-search",
                json={"media_filename": fname, "allow_external_upload": False},
            )
            assert rev_denied.status_code == 403

            # Cancel + Delete case.
            cancel = client.post(f"/api/investigations/{tid}/cancel")
            assert cancel.status_code == 200
            deleted = client.delete(f"/api/investigations/{tid}")
            assert deleted.status_code == 200
            assert client.get(f"/api/investigations/{tid}").status_code == 404

            # Credential save / delete / test routes.
            saved = client.post("/api/credentials", json={"serpapi_api_key": "serp-secret-v22"})
            assert saved.status_code == 200
            deleted_cred = client.delete("/api/credentials/serpapi")
            assert deleted_cred.status_code == 200
            assert deleted_cred.json()["deleted"] is True


class TestCLIAndMCPParityV22:
    def test_cli_non_loopback_bind_refusal_and_subcommands(
        self, tmp_path: Path, tmp_hub_home: Path, monkeypatch, capsys
    ):
        monkeypatch.delenv("AI_OSINT_HUB_API_TOKEN", raising=False)
        rc_refused = cli.main(["serve", "--host", "0.0.0.0", "--port", "8999"])
        assert rc_refused == 1
        err_out = capsys.readouterr().err
        assert "AI_OSINT_HUB_API_TOKEN" in err_out

        # MCP parity checks
        created = mcp_server._service.create("alice@example.com")
        tid = created["target_id"]
        rn = mcp_server.rename_investigation(tid, "MCP Case Title")
        assert rn["status"] == "ok" and rn["title"] == "MCP Case Title"
        rev_denied = mcp_server.reverse_image_search(tid, "missing.png", allow_external_upload=False)
        assert rev_denied["status"] == "error"
        cn = mcp_server.cancel_investigation(tid)
        assert cn["status"] == "ok"
        dl = mcp_server.delete_investigation(tid)
        assert dl["status"] == "ok"

        # CLI auth set/delete for serpapi
        credentials.save_provider("tineye", {"api_key": "tineye-key-123"})
        rc_del = cli.main(["auth", "delete", "tineye", "--json"])
        assert rc_del == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["deleted"] is True

    def test_allow_authorized_tools_parity_across_web_and_mcp(
        self, tmp_path: Path, tmp_hub_home: Path
    ):
        svc = _offline_service(tmp_path)
        app = create_app(svc)

        with TestClient(app) as client:
            web_default = client.post(
                "/api/investigations",
                json={"raw_input": "alice@example.com", "profile": "deep", "wait": True},
            )
            assert web_default.status_code == 200
            tid_def = web_default.json()["target_id"]
            assert (
                client.get(f"/api/investigations/{tid_def}").json()["investigation"]["config"]["scope"][
                    "allow_authorized_tools"
                ]
                is False
            )

            web_auth = client.post(
                "/api/investigations",
                json={
                    "raw_input": "alice@example.com",
                    "profile": "deep",
                    "allow_authorized_tools": True,
                    "wait": True,
                },
            )
            assert web_auth.status_code == 200
            tid_auth = web_auth.json()["target_id"]
            assert (
                client.get(f"/api/investigations/{tid_auth}").json()["investigation"]["config"]["scope"][
                    "allow_authorized_tools"
                ]
                is True
            )

        orig_svc = mcp_server._service
        mcp_server._service = svc
        try:
            mcp_def = mcp_server.investigate(
                "alice@example.com",
                max_iterations=1,
                max_tool_calls=1,
                profile="deep",
                include_report=False,
            )
            assert mcp_def["status"] in {"completed", "terminated"}
            st_def = mcp_server.status(mcp_def["target_id"])
            assert st_def["investigation"]["config"]["scope"]["allow_authorized_tools"] is False
            mcp_auth = mcp_server.investigate(
                "alice@example.com",
                max_iterations=1,
                max_tool_calls=1,
                profile="deep",
                allow_authorized_tools=True,
                include_report=False,
            )
            assert mcp_auth["status"] in {"completed", "terminated"}
            st = mcp_server.status(mcp_auth["target_id"])
            assert st["investigation"]["config"]["scope"]["allow_authorized_tools"] is True
        finally:
            mcp_server._service = orig_svc
