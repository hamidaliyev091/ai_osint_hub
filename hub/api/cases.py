"""Case lifecycle, SSE stream, ERKG payload, reports, analytics, timeline, and diff routes."""

from __future__ import annotations

import asyncio
import base64
import binascii
import inspect
import json
import time
from pathlib import Path
from typing import Any, AsyncIterator, Optional

from fastapi import APIRouter, Body, File, Form, HTTPException, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse

from hub.api.deps import (
    EXPORT_REPORT_FORMATS,
    MAX_VISUAL_UPLOAD_BYTES,
    REPORT_FORMATS,
    STREAM_DEADLINE_BUFFER_SEC,
    STREAM_KEEPALIVE_SEC,
    STREAM_MAX_SECONDS,
    STREAM_POLL_INTERVAL_SEC,
    TERMINAL_STATUSES,
    _STATUS_ORDER,
    ApproveReviewRequest,
    ConflictExclusionRequest,
    InvestigateRequest,
    RenameInvestigationRequest,
    ReportExportRequest,
    ResolveContradictionRequest,
    StepBatchRequest,
    StepRequest,
    _call,
    _call_maybe_async,
    _ensure_html_document,
    _error_payload,
    _investigation_exists,
    _text,
    _value,
    read_limited_upload,
)
from hub.api.engagements import (
    DEFAULT_IMPORT_MAX_BODY_BYTES,
    ENGAGEMENT_FORM_LIMITS,
)
from hub.erkg.graph import GraphView
from hub.ingest.case_bridge import RoEValidationError, StrictScopeViolationError
from hub.ingest.json_stream import JSONDepthError, JSONStreamLimitError
from hub.ingest.nmap_parser import NmapParseError, XMLSecurityError
from hub.ingest.pipeline import StreamSizeLimitError, UnsupportedFormatError
from hub.investigation.engine import EngineError
from hub.models import EpistemicStatus
from hub.service import InvestigationService


# ════════════════════════════════════════════════════════════════════════
# Request / ERKG payload helpers (re-exported by hub.web)
# ════════════════════════════════════════════════════════════════════════

def _seed_dict(request: InvestigateRequest) -> Optional[dict[str, Any]]:
    seeds: dict[str, Any] = {
        "name": request.name,
        "usernames": list(request.usernames),
        "emails": list(request.emails),
        "domains": list(request.domains),
        "phones": list(request.phones),
        "organizations": [request.org] if request.org else [],
        "locations": [request.location] if request.location else [],
        "urls": list(request.urls),
        "ips": list(request.ips),
    }
    cleaned = {k: v for k, v in seeds.items() if v not in (None, "", [])}
    return cleaned or None


def _scope_dict(request: InvestigateRequest) -> Optional[dict[str, Any]]:
    scope: dict[str, Any] = {}
    for field_name in (
        "allow_domains",
        "deny_domains",
        "allow_ips",
        "allow_cidrs",
        "deny_cidrs",
        "allow_asns",
        "deny_urls",
        "allow_entities",
        "deny_entities",
    ):
        raw_values = getattr(request, field_name, None) or []
        cleaned = [str(v).strip() for v in raw_values if str(v).strip()]
        if cleaned:
            scope[field_name] = cleaned
    if request.allow_active_recon:
        scope["allow_active_recon"] = True
    if request.allow_authorized_tools:
        scope["allow_authorized_tools"] = True
    if request.profile and str(request.profile).strip():
        scope["profile"] = str(request.profile).strip().lower()
    if request.roe is not None:
        scope["roe"] = request.roe
    if request.require_signed_roe:
        scope["require_signed_roe"] = True
    if request.proxy_url and str(request.proxy_url).strip():
        scope["proxy_url"] = str(request.proxy_url).strip()
    if request.ua_profile and str(request.ua_profile).strip():
        scope["ua_profile"] = str(request.ua_profile).strip().lower()
    if request.target_max_rps is not None:
        scope["target_max_rps"] = float(request.target_max_rps)
    return scope or None


def _budget_overrides(request: InvestigateRequest) -> dict[str, Any]:
    overrides: dict[str, Any] = {
        "max_iterations": request.max_iterations,
        "max_tool_calls": request.max_tool_calls,
        "wall_clock_timeout_sec": request.wall_clock_timeout_sec,
        "min_pivot_threshold": request.min_pivot_threshold,
    }
    if request.default_region and str(request.default_region).strip():
        overrides["default_region"] = str(request.default_region).strip().upper()
    return overrides


def _decode_seed_images(entries: list[dict[str, Any]]) -> Optional[list[dict[str, Any]]]:
    if not entries:
        return None
    decoded_list: list[dict[str, Any]] = []
    for idx, item in enumerate(entries[:10]):
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail="seed_images entries must be objects")
        b64 = item.get("data_base64")
        if not isinstance(b64, str) or not b64.strip():
            raise HTTPException(status_code=400, detail="seed image entry missing data_base64")
        raw_b64 = b64.strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1].strip()
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise HTTPException(status_code=400, detail=f"invalid seed image base64: {exc}")
        if len(raw_bytes) > MAX_VISUAL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="seed image exceeds 5 MB limit")
        fname = Path(str(item.get("filename") or f"seed_{idx + 1}.png")).name or f"seed_{idx + 1}.png"
        decoded_list.append({
            "filename": fname,
            "data": raw_bytes,
            "source_label": _text(item.get("source_label") or "seed_image", 60) or "seed_image",
        })
    return decoded_list


def _best_status(statuses: list[EpistemicStatus]) -> str:
    if not statuses:
        return EpistemicStatus.SINGLE_SOURCE_LEAD.value
    return min(statuses, key=lambda status: _STATUS_ORDER.get(status, 9)).value


def _claim_object_text(claim, entity_index: dict[str, Any]) -> str:
    if claim.object_id is not None:
        entity = entity_index.get(claim.object_id)
        if entity is not None:
            return f"{entity.type.value}:{entity.canonical_value}"
        return claim.object_id
    try:
        text = json.dumps(claim.object_literal, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(claim.object_literal)
    return _text(text, 200)


def _entity_payload(entity) -> dict[str, Any]:
    return {
        "entity_id": entity.entity_id,
        "type": entity.type.value,
        "value": _text(entity.canonical_value),
        "display_value": _text(entity.display_value, 500),
        "aliases": [_text(alias, 200) for alias in entity.aliases[:10]],
        "first_seen": entity.first_seen,
        "last_seen": entity.last_seen,
    }


def _claim_payload(claim) -> dict[str, Any]:
    payload = claim.model_dump(mode="json")
    payload["predicate"] = _text(claim.predicate, 200)
    if claim.object_literal is not None:
        payload["object_literal"] = _value(claim.object_literal, 300)
    return payload


def _artifact_payload(artifact) -> dict[str, Any]:
    return {
        "artifact_id": artifact.artifact_id,
        "source_tool": _text(artifact.source_tool, 80),
        "timestamp_utc": artifact.timestamp_utc,
        "invocation_params_hash": artifact.invocation_params_hash,
        "raw_output_sha256": artifact.raw_output_sha256,
        "raw_evidence_snippet": _text(artifact.raw_evidence_snippet, 4000),
        "epistemic_status": artifact.epistemic_status.value,
        "confidence": round(float(artifact.confidence), 3),
        "parser_version": _text(artifact.parser_version, 40),
        "raw_output_path": artifact.raw_output_path,
        "stdout_bytes": artifact.stdout_bytes,
        "truncated": bool(artifact.truncated),
    }


def _ledger_payload(record) -> dict[str, Any]:
    return {
        "tool_id": _text(record.tool_id, 80),
        "entity_id": record.entity_id,
        "status": record.status.value,
        "error_code": record.error_code.value if record.error_code else None,
        "artifact_id": record.artifact_id,
        "run_at": record.run_at,
        "duration_ms": record.duration_ms,
        "error_message": _text(record.error_message, 500),
    }


def _hypothesis_payload(hypothesis) -> dict[str, Any]:
    return {
        "hypothesis_id": hypothesis.hypothesis_id,
        "type": hypothesis.hypothesis_type.value,
        "question": _text(hypothesis.question, 500),
        "status": hypothesis.status.value,
        "target_entity_id": hypothesis.target_entity_id,
        "proposed_tool_ids": [_text(tool, 80) for tool in hypothesis.proposed_tool_ids],
        "rationale": _text(hypothesis.rationale, 500),
        "created_at": hypothesis.created_at,
        "closing_note": _text(hypothesis.closing_note, 300),
    }


def _contradiction_payload(contradiction, entity_index: dict[str, Any]) -> dict[str, Any]:
    subject = entity_index.get(contradiction.subject_id)
    return {
        "contradiction_id": contradiction.contradiction_id,
        "subject_id": contradiction.subject_id,
        "subject": (
            f"{subject.type.value}:{subject.canonical_value}"
            if subject is not None
            else contradiction.subject_id
        ),
        "predicate": _text(contradiction.predicate, 200),
        "claim_a": contradiction.claim_a,
        "claim_b": contradiction.claim_b,
        "created_at": contradiction.created_at,
        "resolved": bool(contradiction.resolved),
        "winning_claim_id": contradiction.winning_claim_id,
        "resolution_note": _text(contradiction.resolution_note, 300),
    }


def _investigation_payload(investigation) -> dict[str, Any]:
    payload = investigation.model_dump(mode="json")
    payload["raw_input"] = _text(investigation.raw_input, 2000)
    if payload.get("title"):
        payload["title"] = _text(investigation.title, 200)
    if payload.get("stop_reason"):
        payload["stop_reason"] = _text(investigation.stop_reason, 200)
    return payload


def _pivot_payload(pivot) -> dict[str, Any]:
    return {
        "pivot_id": pivot.pivot_id,
        "entity_id": pivot.entity_id,
        "tool_id": _text(pivot.tool_id, 80),
        "params": _value(pivot.params, 300),
        "score": round(float(pivot.score), 4),
        "rationale": _text(pivot.rationale, 500),
        "hypothesis_id": pivot.hypothesis_id,
        "score_breakdown": pivot.score_breakdown(),
    }


def build_workbench_graph(
    entities: list[Any],
    claims: list[Any],
    entity_index: dict[str, Any],
) -> dict[str, Any]:
    """Build the SVG graph contract: nodes carry claims, edges are claim edges."""
    claims_by_subject: dict[str, list[Any]] = {entity.entity_id: [] for entity in entities}
    for claim in claims:
        claims_by_subject.setdefault(claim.subject_id, []).append(claim)

    nodes = []
    for entity in entities:
        subject_claims = claims_by_subject.get(entity.entity_id, [])
        status = _best_status([claim.status for claim in subject_claims])
        confidence = round(max((float(claim.confidence) for claim in subject_claims), default=0.0), 3)
        evidence_count = sum(len(claim.artifact_ids) for claim in subject_claims)
        nodes.append({
            "id": entity.entity_id,
            "type": entity.type.value,
            "value": _text(entity.canonical_value, 300),
            "status": status,
            "confidence": confidence,
            "evidence_count": evidence_count,
            "is_hypothesis": status == EpistemicStatus.HYPOTHESIS.value,
            "claims": [{
                "claim_id": claim.claim_id,
                "predicate": _text(claim.predicate, 200),
                "object": _claim_object_text(claim, entity_index),
                "status": claim.status.value,
                "confidence": round(float(claim.confidence), 3),
                "artifact_ids": list(claim.artifact_ids),
            } for claim in subject_claims],
        })

    edges = []
    for claim in claims:
        if claim.object_id is None:
            continue
        if claim.subject_id not in entity_index or claim.object_id not in entity_index:
            continue
        edges.append({
            "id": claim.claim_id,
            "subject": claim.subject_id,
            "predicate": _text(claim.predicate, 200),
            "object": claim.object_id,
            "status": claim.status.value,
            "confidence": round(float(claim.confidence), 3),
            "hypothesis": claim.status == EpistemicStatus.HYPOTHESIS,
            "artifact_ids": list(claim.artifact_ids),
        })
    return {"nodes": nodes, "edges": edges}


def build_investigation_payload(service: InvestigationService, target_id: str) -> dict[str, Any]:
    """Assemble the workbench payload for one investigation."""
    engine = service.engine()
    try:
        store = engine.open_store(target_id)
    except EngineError as exc:
        raise LookupError(str(exc)) from exc
    try:
        investigation = store.get_investigation(target_id)
        if investigation is None:
            raise LookupError(f"investigation not found: {target_id}")
        graph_view = GraphView(store, target_id, investigation.seed_entity_ids)
        entities = list(graph_view.entities.values())
        claims = list(graph_view.claims)
        entity_index = graph_view.entities
        artifacts = [_artifact_payload(artifact) for artifact in store.list_artifacts(target_id)]
        ai_insights: list[dict[str, Any]] = []
        if hasattr(store, "list_ai_insights"):
            try:
                ai_insights = _value(store.list_ai_insights(target_id) or [], 1500)
            except Exception:  # noqa: BLE001
                ai_insights = []
        payload: dict[str, Any] = {
            "target_id": target_id,
            "investigation": _investigation_payload(investigation),
            "stats": store.stats(target_id),
            "graph_summary": graph_view.summary(),
            "entities": [_entity_payload(entity) for entity in entities],
            "claims": [_claim_payload(claim) for claim in claims],
            "contradictions": [
                _contradiction_payload(contradiction, entity_index)
                for contradiction in store.list_contradictions(target_id)
            ],
            "hypotheses": [
                _hypothesis_payload(hypothesis)
                for hypothesis in store.list_hypotheses(target_id)
            ],
            "ledger": [_ledger_payload(record) for record in store.list_ledger(target_id)],
            "graph": build_workbench_graph(entities, claims, entity_index),
            "artifacts": {artifact["artifact_id"]: artifact for artifact in artifacts},
            "ai_insights": ai_insights,
        }
    finally:
        store.close()

    try:
        preview = engine.preview(target_id)
        payload["pivots"] = [_pivot_payload(pivot) for pivot in preview.get("next_pivots", [])]
        payload["objectives"] = preview.get("objectives", [])
    except Exception:  # noqa: BLE001
        payload["pivots"] = []
        payload["objectives"] = []
    return payload


# ════════════════════════════════════════════════════════════════════════
# Server-Sent Events & background runs
# ════════════════════════════════════════════════════════════════════════

def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


def _probe_stream_state(service: InvestigationService, target_id: str) -> Optional[dict[str, Any]]:
    try:
        store = service.engine().open_store(target_id)
    except EngineError:
        return None
    try:
        investigation = store.get_investigation(target_id)
        if investigation is None:
            return None
        stats = store.stats(target_id)
        ledger = [_ledger_payload(record) for record in store.list_ledger(target_id)]
        return {
            "investigation": _investigation_payload(investigation),
            "stats": stats,
            "ledger": ledger,
            "counts": {
                "entities": stats.get("entities", 0),
                "claims": stats.get("claims", 0),
                "artifacts": stats.get("artifacts", 0),
            },
        }
    finally:
        store.close()


async def iter_investigation_events(
    service: InvestigationService,
    target_id: str,
    *,
    poll_interval: float = STREAM_POLL_INTERVAL_SEC,
    max_seconds: float = STREAM_MAX_SECONDS,
    keepalive_interval: float = STREAM_KEEPALIVE_SEC,
) -> AsyncIterator[str]:
    """Yield SSE frames until the investigation stops, errors or times out."""
    started = time.monotonic()
    last_keepalive = started
    previous: Optional[tuple[int, dict[str, int], int]] = None

    while True:
        elapsed = time.monotonic() - started
        state = _probe_stream_state(service, target_id)
        if state is None:
            yield _sse("error", {"target_id": target_id, "error": f"investigation not found: {target_id}"})
            return
        investigation = state["investigation"]
        stats = state["stats"]
        ledger = state["ledger"]
        counts = state["counts"]
        iteration = int(investigation.get("iteration_count", 0))
        status = str(investigation.get("status", ""))

        if previous is None:
            yield _sse("snapshot", {
                "target_id": target_id,
                "investigation": investigation,
                "stats": stats,
                "graph_summary": {
                    "nodes": counts["entities"],
                    "claims": counts["claims"],
                    "artifacts": counts["artifacts"],
                    "ledger_entries": len(ledger),
                },
            })
        else:
            previous_iteration, previous_counts, previous_ledger = previous
            if iteration != previous_iteration:
                yield _sse("iteration", {"target_id": target_id, "iteration": iteration, "status": status, "stats": stats})
            if len(ledger) > previous_ledger:
                yield _sse("ledger", {"target_id": target_id, "entries": ledger[previous_ledger:], "total": len(ledger)})
            if counts != previous_counts:
                yield _sse("graph_delta", {
                    "target_id": target_id,
                    "counts": counts,
                    "previous": previous_counts,
                    "delta": {k: counts[k] - previous_counts.get(k, 0) for k in counts},
                })

        if status in TERMINAL_STATUSES:
            yield _sse("done", {
                "target_id": target_id,
                "status": status,
                "stop_reason": investigation.get("stop_reason"),
                "iterations": iteration,
                "tool_calls": investigation.get("tool_calls", 0),
                "stats": stats,
                "ledger": [{"tool_id": e["tool_id"], "status": e["status"]} for e in ledger],
            })
            return
        if elapsed >= max_seconds:
            yield _sse("timeout", {
                "target_id": target_id,
                "seconds": round(elapsed, 1),
                "note": "stream deadline reached; investigation may still be active",
            })
            return
        if time.monotonic() - last_keepalive >= keepalive_interval:
            last_keepalive = time.monotonic()
            yield ": keepalive\n\n"

        previous = (iteration, counts, len(ledger))
        await asyncio.sleep(poll_interval)


def _stream_deadline_seconds(
    service: InvestigationService,
    target_id: str,
    *,
    probe_fn: Any = None,
) -> float:
    try:
        state = (probe_fn or _probe_stream_state)(service, target_id)
        if state:
            investigation = state["investigation"]
            config = investigation.get("config") or {}
            budgets = config.get("budgets") or {}
            wall = budgets.get("wall_clock_timeout_sec") or investigation.get("wall_clock_timeout_sec")
            if wall:
                return max(60.0, float(wall) + STREAM_DEADLINE_BUFFER_SEC)
    except Exception:  # noqa: BLE001
        pass
    return STREAM_MAX_SECONDS


def _resume_sync(service: InvestigationService, target_id: str) -> Any:
    return service.resume(target_id)


def _mark_background_failure(service: InvestigationService, target_id: str, exc: BaseException) -> None:
    try:
        from hub.models import RunStatus

        store = service.engine().open_store(target_id)
        try:
            store.finish_investigation(
                target_id,
                RunStatus.FAILED,
                f"background_error: {type(exc).__name__}: {exc}"[:500],
            )
        finally:
            store.close()
    except Exception:  # noqa: BLE001
        pass


async def _run_investigation(service: InvestigationService, target_id: str) -> None:
    try:
        result = await asyncio.to_thread(_resume_sync, service, target_id)
        if isinstance(result, dict) and result.get("status") == "error":
            raise RuntimeError("; ".join(str(err) for err in result.get("errors", ["resume failed"])))
    except Exception as exc:  # noqa: BLE001
        _mark_background_failure(service, target_id, exc)


def build_cases_router(
    svc: InvestigationService,
    tasks: set[asyncio.Task[Any]],
    *,
    engagement_store: Any = None,
    import_max_body_bytes: int = DEFAULT_IMPORT_MAX_BODY_BYTES,
) -> APIRouter:
    router = APIRouter()

    @router.post("/api/investigations")
    async def post_investigation(request: InvestigateRequest) -> Any:
        raw_input = (request.raw_input or "").strip()
        seeds = _seed_dict(request)
        scope = _scope_dict(request)
        overrides = _budget_overrides(request)
        if scope:
            overrides["scope"] = scope
        seed_images = _decode_seed_images(request.seed_images)

        if request.wait:
            kwargs: dict[str, Any] = {
                **overrides,
                "include_report": True,
                "report_format": "md",
                "structured_seeds": seeds,
                "profile": scope.get("profile") if scope else None,
                "seed_images": seed_images,
            }
            try:
                result = await asyncio.to_thread(_call, svc.investigate, raw_input, **kwargs)
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=500, detail=f"investigation failed: {type(exc).__name__}: {exc}")
            if not isinstance(result, dict) or result.get("status") == "error":
                raise HTTPException(
                    status_code=400,
                    detail=(result.get("errors") if isinstance(result, dict) else None) or ["investigation rejected"],
                )
            return JSONResponse(jsonable_encoder(result))

        create_kwargs: dict[str, Any] = {
            "overrides": overrides,
            "structured_seeds": seeds,
            "seed_images": seed_images,
            "profile": scope.get("profile") if scope else None,
            "default_region": overrides.get("default_region"),
        }
        try:
            created = await asyncio.to_thread(_call, svc.create, raw_input, **create_kwargs)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=f"failed to create investigation: {type(exc).__name__}: {exc}")
        target_id = (created or {}).get("target_id") if isinstance(created, dict) else None
        if not target_id:
            raise HTTPException(
                status_code=400,
                detail=(created.get("errors") if isinstance(created, dict) else None) or ["failed to initialize investigation"],
            )
        task = asyncio.create_task(_run_investigation(svc, target_id))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return JSONResponse({
            "status": "started",
            "target_id": target_id,
            "state_path": created.get("state_path"),
            "stats": created.get("stats"),
            "candidate_count": created.get("candidate_count"),
        })

    @router.get("/api/investigations")
    def list_investigations() -> Any:
        try:
            result = svc.list_investigations()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                {**_error_payload(f"list failed: {type(exc).__name__}: {exc}"), "count": 0, "investigations": []},
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/investigations/summaries")
    def list_investigation_summaries() -> Any:
        try:
            result = svc.list_case_summaries()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                {**_error_payload(f"summaries failed: {type(exc).__name__}: {exc}"), "count": 0, "cases": []},
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/investigations/{target_id}/review")
    def get_investigation_review(
        target_id: str,
        audience: Optional[str] = None,
        report_redact_pii: Optional[bool] = None,
        include_archive: Optional[bool] = None,
        archive_redact_pii: Optional[bool] = None,
        keep_stripped_media: Optional[bool] = None,
    ) -> Any:
        profile_override: Optional[dict[str, Any]] = None
        if any(
            v is not None
            for v in (report_redact_pii, include_archive, archive_redact_pii, keep_stripped_media)
        ):
            profile_override = {
                "report_redact_pii": True if report_redact_pii is None else bool(report_redact_pii),
                "include_archive": False if include_archive is None else bool(include_archive),
                "archive_redact_pii": True if archive_redact_pii is None else bool(archive_redact_pii),
                "keep_stripped_media": False if keep_stripped_media is None else bool(keep_stripped_media),
            }
        result = svc.case_review(
            target_id,
            audience=audience,
            redaction_profile=profile_override,
        )
        if isinstance(result, dict) and result.get("status") == "error":
            status_code = int(result.get("http_status") or 400)
            message = "; ".join(str(err) for err in result.get("errors", []))
            raise HTTPException(status_code=status_code, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/investigations/{target_id}/review/exclusions")
    def create_conflict_exclusion_route(
        target_id: str,
        payload: ConflictExclusionRequest,
    ) -> Any:
        result = svc.exclude_conflict(
            target_id,
            payload.contradiction_id,
            expected_revision=payload.expected_revision,
            reason=payload.reason,
        )
        if isinstance(result, dict) and result.get("status") == "error":
            status_code = int(result.get("http_status") or 400)
            message = "; ".join(str(err) for err in result.get("errors", []))
            raise HTTPException(status_code=status_code, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.delete("/api/investigations/{target_id}/review/exclusions/{contradiction_id}")
    def delete_conflict_exclusion_route(
        target_id: str,
        contradiction_id: str,
        expected_revision: Optional[int] = None,
    ) -> Any:
        result = svc.clear_conflict_exclusion(target_id, contradiction_id, expected_revision=expected_revision)
        if isinstance(result, dict) and result.get("status") == "error":
            status_code = int(result.get("http_status") or 400)
            message = "; ".join(str(err) for err in result.get("errors", []))
            raise HTTPException(status_code=status_code, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/investigations/{target_id}/review/approve")
    def approve_review_route(
        target_id: str,
        payload: ApproveReviewRequest,
    ) -> Any:
        result = svc.approve_review_snapshot(
            target_id,
            expected_snapshot_fingerprint=payload.expected_snapshot_fingerprint,
            expected_revision=payload.expected_revision,
            audience=payload.audience,
            redaction_profile=payload.redaction_profile,
        )
        if isinstance(result, dict) and result.get("status") == "error":
            status_code = int(result.get("http_status") or 400)
            message = "; ".join(str(err) for err in result.get("errors", []))
            raise HTTPException(status_code=status_code, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/investigations/{target_id}")
    def get_investigation(target_id: str) -> Any:
        try:
            payload = build_investigation_payload(svc, target_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"failed to read investigation: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(payload))

    @router.get("/api/investigations/{target_id}/stream")
    def stream_investigation(target_id: str) -> StreamingResponse:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        return StreamingResponse(
            iter_investigation_events(svc, target_id, max_seconds=_stream_deadline_seconds(svc, target_id)),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    @router.post("/api/investigations/{target_id}/step")
    def step_investigation(target_id: str, payload: Optional[StepRequest] = Body(default=None)) -> Any:
        pivot_id = payload.pivot_id if payload is not None else None
        try:
            result = svc.step(target_id, pivot_id=pivot_id)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"step failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message:
                raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/investigations/{target_id}/step-batch")
    async def step_batch_investigation(
        target_id: str,
        payload: Optional[StepBatchRequest] = Body(default=None),
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        max_pivots = payload.max_pivots if payload is not None else 3
        try:
            result = await asyncio.to_thread(_call, svc.step_batch, target_id, max_pivots=max_pivots)
            if inspect.isawaitable(result):
                result = await result
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"step-batch failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.post("/api/investigations/{target_id}/cancel")
    def cancel_investigation_route(target_id: str) -> Any:
        result = svc.cancel_investigation(target_id)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            raise HTTPException(status_code=400, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.delete("/api/investigations/{target_id}")
    def delete_investigation_route(target_id: str) -> Any:
        result = svc.delete_investigation(target_id)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            raise HTTPException(status_code=400, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.patch("/api/investigations/{target_id}")
    def rename_investigation_route(target_id: str, payload: RenameInvestigationRequest) -> Any:
        result = svc.rename_investigation(target_id, payload.title)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            raise HTTPException(status_code=400, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/investigations/{target_id}/contradictions/{contradiction_id}/resolve")
    def resolve_contradiction_route(
        target_id: str,
        contradiction_id: str,
        payload: ResolveContradictionRequest,
    ) -> Any:
        result = svc.resolve_contradiction(
            target_id,
            contradiction_id,
            winning_claim_id=payload.winning_claim_id,
            note=payload.note,
        )
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "investigation not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            if "contradiction not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            raise HTTPException(status_code=400, detail=message)
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/investigations/{target_id}/report")
    def get_report(target_id: str, format: str = "md", redact_pii: bool = False) -> Any:
        report_format = (format or "md").strip().lower()
        if report_format not in REPORT_FORMATS:
            raise HTTPException(status_code=400, detail=f"unsupported report format: {format!r}")
        try:
            result = svc.report(target_id, fmt=report_format, redact_pii=bool(redact_pii))
        except EngineError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"report failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            http_status = int(result.get("http_status") or 500)
            message = "; ".join(
                str(err) for err in (result.get("errors", []) if isinstance(result, dict) else ["report failed"])
            )
            if "not found" in message:
                raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
            if http_status == 409:
                raise HTTPException(status_code=409, detail=message)
            return JSONResponse(_error_payload(message), status_code=http_status)

        content = result.get("content") or ""
        if report_format == "html":
            return HTMLResponse(
                content=_ensure_html_document(content),
                headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"},
            )
        if report_format == "json":
            try:
                parsed = json.loads(content)
            except (json.JSONDecodeError, TypeError):
                parsed = result.get("dossier") or {"target_id": target_id, "content": content}
            return JSONResponse(jsonable_encoder(parsed))
        return PlainTextResponse(content=content, media_type="text/markdown")

    @router.post("/api/investigations/{target_id}/report/export")
    def export_branded_report(target_id: str, body: ReportExportRequest) -> Any:
        report_format = (body.format or "pdf").strip().lower()
        if report_format not in EXPORT_REPORT_FORMATS:
            raise HTTPException(
                status_code=400,
                detail=f"unsupported report format: {body.format!r} (expected one of {sorted(EXPORT_REPORT_FORMATS)})",
            )
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = svc.report(
                target_id,
                fmt=report_format,
                branding=body.branding,
                redact_pii=bool(body.redact_pii),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"report export failed: {type(exc).__name__}: {exc}"), status_code=500)
        if not isinstance(result, dict) or result.get("status") == "error":
            message = "; ".join(
                str(err) for err in (result.get("errors", []) if isinstance(result, dict) else ["report failed"])
            )
            http_status = int(result.get("http_status") or 500) if isinstance(result, dict) else 500
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
            if http_status in {400, 402, 501}:
                raise HTTPException(status_code=http_status, detail=message)
            return JSONResponse(_error_payload(message), status_code=http_status)

        raw_bytes = result.get("content_bytes")
        if raw_bytes is None:
            raw_bytes = str(result.get("content") or "").encode("utf-8")
        media_type = str(result.get("media_type") or "application/octet-stream")
        safe_id = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in target_id) or "case"
        return Response(
            content=raw_bytes,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{safe_id}-report.{report_format}"',
                "Cache-Control": "no-store",
            },
        )

    @router.get("/api/investigations/{target_id}/analytics")
    async def get_analytics(
        target_id: str,
        source_id: Optional[str] = None,
        dest_id: Optional[str] = None,
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = await _call_maybe_async(svc.analytics, target_id, source_id=source_id, dest_id=dest_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"analytics failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/investigations/{target_id}/timeline")
    async def get_timeline(target_id: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = await _call_maybe_async(svc.timeline, target_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"timeline failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/investigations/{target_id}/diff/{other_id}")
    async def get_diff(target_id: str, other_id: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        if not _investigation_exists(svc, other_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {other_id}")
        try:
            result = await _call_maybe_async(svc.diff, target_id, other_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"diff failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/investigations/{target_id}/overview")
    async def get_investigation_overview(target_id: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = await _call_maybe_async(svc.overview, target_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"overview failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1500)))

    @router.get("/api/investigations/{target_id}/findings")
    async def get_investigation_findings(target_id: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = await _call_maybe_async(svc.findings, target_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(_error_payload(f"findings failed: {type(exc).__name__}: {exc}"), status_code=500)
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1500)))

    @router.post(
        "/api/investigations/{target_id}/ingest",
        max_body_size=import_max_body_bytes,
        form_limits=ENGAGEMENT_FORM_LIMITS,
    )
    async def ingest_case_scan_route(
        target_id: str,
        file: Optional[UploadFile] = File(default=None),
        strict_scope: bool = Form(default=False),
        scanner: Optional[str] = Form(default=None),
    ) -> Any:
        if file is None:
            raise HTTPException(status_code=400, detail="multipart file upload is required")
        try:
            if not _investigation_exists(svc, target_id):
                raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
            raw_bytes = await read_limited_upload(file, import_max_body_bytes, label="scan upload")
            result = await asyncio.to_thread(
                svc.ingest_case_scan,
                target_id,
                raw_bytes,
                filename=file.filename or "",
                strict_scope=bool(strict_scope),
                scanner_hint=scanner,
                engagement_store=engagement_store,
                max_bytes=import_max_body_bytes,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except StrictScopeViolationError as exc:
            return JSONResponse(
                jsonable_encoder({
                    "status": "rejected",
                    "code": "ingest_rejected_strict_scope",
                    "detail": str(exc),
                    "summary": exc.summary,
                }),
                status_code=403,
                headers={"Cache-Control": "no-cache"},
            )
        except RoEValidationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except StreamSizeLimitError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (
            XMLSecurityError,
            JSONDepthError,
            JSONStreamLimitError,
            UnsupportedFormatError,
            NmapParseError,
            ValueError,
        ) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            await file.close()
        return JSONResponse(
            jsonable_encoder(result),
            headers={"Cache-Control": "no-cache"},
        )

    return router
