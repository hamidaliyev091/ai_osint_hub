import json
from hashlib import sha256
from pathlib import Path

from hub.demo import DEMO_TARGET_ID, seed_demo_case
from hub.erkg.store import ERKGStore
from hub.models import EpistemicStatus


def test_demo_artifacts_match_their_recorded_bytes(tmp_path, monkeypatch):
    isolated_home = tmp_path / "hub_home"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(isolated_home))

    seeded = seed_demo_case(
        state_root=isolated_home,
        overwrite=False,
    )
    case_dir = Path(seeded["state_path"])
    assert case_dir.is_relative_to(tmp_path)

    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=DEMO_TARGET_ID)
    try:
        artifacts = store.list_artifacts(DEMO_TARGET_ID)
        claims = store.list_claims(DEMO_TARGET_ID)
    finally:
        store.close()

    assert len(artifacts) == 12

    mismatches = []
    for artifact in artifacts:
        artifact_path = Path(artifact.raw_output_path or "")
        assert artifact_path.is_relative_to(case_dir)
        content = artifact_path.read_bytes()
        actual_sha256 = sha256(content).hexdigest()
        if len(content) != artifact.stdout_bytes or actual_sha256 != artifact.raw_output_sha256:
            mismatches.append(
                {
                    "filename": artifact_path.name,
                    "type": artifact_path.suffix.lstrip(".").upper(),
                    "recorded_length": artifact.stdout_bytes,
                    "actual_length": len(content),
                    "recorded_sha256": artifact.raw_output_sha256,
                    "actual_sha256": actual_sha256,
                }
            )

    artifact_ids = {artifact.artifact_id for artifact in artifacts}
    non_hypothesis_claims = [
        claim for claim in claims if claim.status != EpistemicStatus.HYPOTHESIS
    ]
    uncited_claim_ids = [claim.claim_id for claim in non_hypothesis_claims if not claim.artifact_ids]
    assert not uncited_claim_ids, f"Non-hypothesis claims without citations: {uncited_claim_ids!r}"
    unresolved_references = [
        {
            "claim_id": claim.claim_id,
            "artifact_id": artifact_id,
        }
        for claim in non_hypothesis_claims
        for artifact_id in claim.artifact_ids
        if artifact_id not in artifact_ids
    ]

    assert not mismatches and not unresolved_references, (
        f"Synthetic artifact byte mismatches: {mismatches!r}; "
        f"unresolved non-hypothesis claim references: {unresolved_references!r}"
    )

    media_artifact, = (artifact for artifact in artifacts if artifact.source_tool == "media_forensics")
    media_path = case_dir / "raw" / "011_media_forensics.json"
    assert Path(media_artifact.raw_output_path) == media_path
    media = json.loads(media_path.read_bytes())
    assert media["local_artifact"] == "media/aurora_github.png"

    png_bytes = (case_dir / "raw" / "011_evance_avatar.png").read_bytes()
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert (case_dir / media["local_artifact"]).read_bytes() == png_bytes
    png_sha256 = sha256(png_bytes).hexdigest()
    assert media["sha256"] == png_sha256
    assert media_artifact.raw_output_sha256 != png_sha256
