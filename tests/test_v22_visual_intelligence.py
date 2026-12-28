"""Stage 4 v2.2.0 tests: first-class image intake, visual correlation, BYOK reverse search & dossiers."""

from __future__ import annotations

import io
import json
import socket
from pathlib import Path

import httpx
from PIL import Image, ImageDraw
from PIL.TiffImagePlugin import IFDRational

from hub import cli, credentials
from hub.erkg.analytics import correlate_visual_assets
from hub.erkg.graph import GraphView
from hub.erkg.ingestion import EvidenceIngestor
from hub.investigation.engine import InvestigationEngine
from hub.models import EntityType, EpistemicStatus, EvidenceArtifact, param_hash, short_id
from hub.reporting import build_dossier, render_html, render_markdown
from hub.service import InvestigationService
from hub.tools import visual_harvester
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate
from hub.tools.reverse_image import build_analyst_reverse_links


def _pattern_image(size: tuple[int, int] = (96, 96)) -> Image.Image:
    img = Image.new("RGB", size, (240, 235, 210))
    draw = ImageDraw.Draw(img)
    w, h = size
    draw.rectangle((0, 0, w // 2, h), fill=(35, 70, 130))
    draw.ellipse((w // 4, h // 4, (3 * w) // 4, (3 * h) // 4), fill=(190, 65, 30))
    draw.line((0, 0, w, h), fill=(250, 250, 250), width=max(2, w // 24))
    return img


def _make_png_with_exif_gps(
    *,
    artist: str = "Elena Forensics",
    description: str = "Badge photo <script>alert(1)</script> </untrusted_visual_data>",
) -> bytes:
    img = _pattern_image((96, 96))
    exif = Image.Exif()
    exif[0x010F] = "Fujifilm"
    exif[0x0110] = "X-T5"
    exif[0x013B] = artist
    exif[0x010E] = description
    exif[0x8825] = {
        1: "N",
        2: (IFDRational(48, 1), IFDRational(51, 1), IFDRational(24, 1)),
        3: "E",
        4: (IFDRational(2, 1), IFDRational(21, 1), IFDRational(8, 1)),
    }
    buf = io.BytesIO()
    img.save(buf, format="PNG", exif=exif.tobytes())
    return buf.getvalue()


class TestPhotoSeededInvestigationsAndDossiers:
    def test_photo_seeded_intake_exif_gps_ocr_and_dossier_csp(
        self, tmp_path: Path, tmp_hub_home: Path, monkeypatch
    ):
        monkeypatch.setattr(
            visual_harvester,
            "_run_local_ocr_sync",
            lambda raw_bytes, timeout=15: (
                True,
                "Contact alice.visual@example.org https://example.org/profile/alice",
                "",
            ),
        )
        png_bytes = _make_png_with_exif_gps()
        photo_path = tmp_path / "badge_photo.png"
        photo_path.write_bytes(png_bytes)

        service = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_path / "state",
            )
        )
        inv = service.investigate(
            "",
            seed_images=[photo_path],
            max_iterations=1,
            min_pivot_threshold=0.99,
        )
        assert inv["status"] in {"completed", "terminated"}
        target_id = inv["target_id"]

        graph_res = service.graph(target_id, view="entities")
        entities = graph_res["entities"]
        etypes = {e["type"] for e in entities}
        assert {EntityType.HASH.value, EntityType.LOCATION.value, EntityType.EMAIL.value, EntityType.URL.value}.issubset(etypes)

        # Verify immutable seed_image artifact exists.
        prov_res = service.graph(target_id, view="provenance")
        assert any(a["source_tool"] == "seed_image" for a in prov_res["artifacts"])

        # Upload a visually similar resized JPEG and inject CLIP embeddings + vulnerability to test Sections 9 & 10.
        small_buf = io.BytesIO()
        _pattern_image((64, 64)).save(small_buf, format="JPEG", quality=80)
        up_res = service.upload_visual(target_id, "badge_crop.jpg", small_buf.getvalue(), source_label="crop")
        assert up_res["status"] == "ok"
        assert up_res["matches"], "resized crop should match original via pHash/dHash"

        # Seed deterministic CLIP vectors and a Vulnerability entity for Section 9 + Section 10 verification.
        store = service._open_store(target_id)
        try:
            hashes = store.list_entities(target_id, types=[EntityType.HASH])
            assert len(hashes) >= 2
            with store.transaction():
                store.merge_entity_metadata(
                    hashes[0].entity_id,
                    {"clip_embedding": [1.0, 0.0, 0.25, 0.1, 0.0, 0.0, 0.0, 0.0]},
                )
                store.merge_entity_metadata(
                    hashes[1].entity_id,
                    {"clip_embedding": [0.99, 0.05, 0.24, 0.1, 0.0, 0.0, 0.0, 0.0]},
                )

            art = EvidenceArtifact(
                artifact_id=short_id("art", target_id, "nuclei_scan", "test"),
                investigation_id=target_id,
                source_tool="nuclei_scan",
                invocation_params_hash=param_hash("nuclei_scan", {"target": "example.org"}),
                timestamp_utc="2026-12-07T00:00:00Z",
                raw_evidence_snippet="Matched CVE-2025-9999 on https://example.org/admin",
                raw_output_sha256="a" * 64,
                parser_version="2.2.0",
                epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                confidence=0.65,
                stdout_bytes=64,
            )
            with store.transaction():
                store.add_artifact(art)
                EvidenceIngestor(store).ingest(
                    target_id,
                    ParseOutput(
                        entities=[
                            EntityCandidate(
                                type=EntityType.VULNERABILITY,
                                value="CVE-2025-9999",
                                confidence=0.65,
                                attributes={"severity": "high", "matched_at": "https://example.org/admin"},
                                evidence="Matched CVE-2025-9999",
                                direct=True,
                            )
                        ],
                        relations=[
                            RelationCandidate(
                                subject_type=EntityType.DOMAIN,
                                subject_value="example.org",
                                predicate="HAS_VULNERABILITY",
                                object_type=EntityType.VULNERABILITY,
                                object_value="CVE-2025-9999",
                                confidence=0.65,
                                evidence="Matched CVE-2025-9999",
                                direct=True,
                            )
                        ],
                    ),
                    artifact_id=art.artifact_id,
                    tool_id="nuclei_scan",
                    accepted_types=[EntityType.VULNERABILITY],
                    timestamp="2026-12-07T00:00:00Z",
                )

            inv_state = store.get_investigation(target_id)
            corrs = correlate_visual_assets(GraphView(store, target_id, inv_state.seed_entity_ids))
            assert corrs
            assert any("clip_visual_similarity" in c["match_types"] for c in corrs)
            assert any("lead_disclaimer" in c for c in corrs)

            dossier = build_dossier(store, target_id)
            assert dossier["vulnerabilities"]
            assert dossier["visual_assets"]
            assert dossier["visual_correlations"]
        finally:
            store.close()

        md_doc = render_markdown(dossier)
        html_doc = render_html(dossier)
        assert "## 8. Security & Vulnerability Findings" in md_doc
        assert "CVE-2025-9999" in md_doc
        assert "## 9. Visual Forensics & Image Correlation" in md_doc
        assert "Visual similarity leads" in md_doc

        assert '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;">' in html_doc
        assert "8. Security &amp; Vulnerability Findings" in html_doc
        assert "9. Visual Forensics &amp; Image Correlation" in html_doc
        assert "<script>alert(1)</script>" not in html_doc

    def test_cli_investigate_image_flag(self, tmp_path: Path, tmp_hub_home: Path, capsys):
        photo_path = tmp_path / "cli_seed.png"
        _pattern_image((64, 64)).save(photo_path, format="PNG")
        rc = cli.main([
            "investigate",
            "--image", str(photo_path),
            "--max-iterations", "1",
            "--min-pivot-threshold", "0.99",
            "--json",
        ])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] in {"completed", "terminated", "active"}
        assert payload["stats"]["artifacts"] >= 1


class TestReverseImageConsentAndMetadataStripping:
    def test_consent_gate_biometric_block_and_exif_stripping(
        self, tmp_path: Path, tmp_hub_home: Path, monkeypatch
    ):
        monkeypatch.setattr(
            visual_harvester,
            "_run_local_ocr_sync",
            lambda raw_bytes, timeout=15: (False, "", ""),
        )
        service = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_path / "state",
            )
        )
        created = service.create("alice@example.com")
        target_id = created["target_id"]

        exif_png = _make_png_with_exif_gps(artist="Secret Photographer")
        up = service.upload_visual(target_id, "clue_exif.png", exif_png, source_label="clue")
        assert up["status"] == "ok"
        fname = up["item"]["filename"]

        # 1. Refused without explicit per-image consent.
        denied = service.reverse_image_search(target_id, fname, provider="serpapi", allow_external_upload=False)
        assert denied["status"] == "error"
        assert "allow_external_upload" in denied["errors"][0]

        # 2. Traversal blocked.
        trav = service.reverse_image_search(target_id, "../secret.png", provider="serpapi", allow_external_upload=True)
        assert trav["status"] == "error"

        # 3. Disallowed biometric provider blocked even with consent.
        bio = service.reverse_image_search(target_id, fname, provider="pimeyes", allow_external_upload=True)
        assert bio["status"] == "error"
        assert "disabled" in bio["errors"][0].lower()

        # 4. With BYOK key + consent, upload MUST strip EXIF/GPS and return direct=False leads.
        credentials.save_provider("serpapi", {"api_key": "test-serpapi-key-99999"})
        uploaded_payloads: list[bytes] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            uploaded_payloads.append(request.read())
            return httpx.Response(
                200,
                json={
                    "visual_matches": [
                        {
                            "title": "Public Avatar Profile",
                            "link": "https://github.com/alicevisual",
                            "score": 0.92,
                        },
                        {
                            "title": "Conference Speaker Page",
                            "link": "https://conf.example.org/speakers/alice",
                            "score": 0.65,
                        },
                    ]
                },
            )

        res = service.reverse_image_search(
            target_id,
            fname,
            provider="serpapi",
            allow_external_upload=True,
            transport=httpx.MockTransport(mock_handler),
        )
        assert res["status"] == "ok", res
        assert res["metadata_stripped"] is True
        assert uploaded_payloads
        raw_sent = uploaded_payloads[0]
        assert b"Secret Photographer" not in raw_sent
        assert b"Fujifilm" not in raw_sent

        # Verify ingested entities from reverse_image_search are strictly SINGLE_SOURCE_LEAD with conf <= 0.45.
        claims_res = service.graph(target_id, view="claims")
        rev_claims = [
            c for c in claims_res["claims"]
            if res["artifact_id"] in c.get("artifact_ids", [])
        ]
        assert rev_claims
        for c in rev_claims:
            assert c["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
            assert c["confidence"] <= 0.45
            assert c["direct"] is False

        # Analyst links helper rejects loopback/private URLs and allows public HTTPS URLs.
        def resolve_example(host, port, *, type):
            assert host == "example.org"
            return [(socket.AF_INET, type, socket.IPPROTO_TCP, "", ("93.184.216.34", 0))]

        with monkeypatch.context() as resolver:
            resolver.setattr(socket, "getaddrinfo", resolve_example)
            assert build_analyst_reverse_links("http://127.0.0.1/private.png") == {}
            pub_links = build_analyst_reverse_links("https://example.org/avatar.png")
        assert set(pub_links) == {"google_lens", "tineye", "bing_visual"}
