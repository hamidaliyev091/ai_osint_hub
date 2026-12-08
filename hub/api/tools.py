"""Tools, doctor, and credential management API endpoints."""

from __future__ import annotations

import os
from typing import Any, Optional

from fastapi import APIRouter, Body, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from hub.api.deps import CredentialsRequest, DoctorRequest, _error_payload
from hub.service import InvestigationService


def _enrich_tool_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Ensure every tool row classifies into one mutually exclusive UI bucket."""
    enriched: list[dict[str, Any]] = []
    counts = {"ready": 0, "blocked": 0, "needs_key": 0, "missing": 0}
    for row in rows or []:
        item = dict(row)
        mode_val = str(item.get("mode") or "").strip().lower()
        policy_blocked = bool(item.get("policy_blocked")) or mode_val == "intrusive_blocked"
        item["policy_blocked"] = policy_blocked
        raw_ui_status = str(item.get("ui_status") or "").strip().lower()
        auth_status = str(item.get("auth_status") or "").strip().upper()
        if policy_blocked or raw_ui_status == "blocked":
            ui_status = "blocked"
        elif not item.get("available") or raw_ui_status == "missing":
            ui_status = "missing"
        elif (
            raw_ui_status in {"needs_key", "config_missing"}
            or auth_status in {"MISSING_KEY", "PARTIAL", "OPTIONAL_UNCONFIGURED"}
        ):
            ui_status = "needs_key"
        else:
            ui_status = "ready"
        item["ui_status"] = ui_status
        item.setdefault("availability_reason", "available" if ui_status == "ready" else ui_status)
        counts[ui_status] += 1
        enriched.append(item)
    return enriched, counts


def build_tools_router(svc: InvestigationService) -> APIRouter:
    router = APIRouter()

    @router.get("/api/tools")
    def get_tools(refresh: bool = False) -> Any:
        try:
            result = svc.tools(refresh=refresh)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"tools check failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        enriched_rows, ui_counts = _enrich_tool_rows(result.get("tools", []))
        return JSONResponse(
            jsonable_encoder({
                "status": "ok",
                "tools": enriched_rows,
                "available": result.get("available", 0),
                "total": result.get("total", 0),
                "ready": ui_counts["ready"],
                "blocked": ui_counts["blocked"],
                "needs_key": ui_counts["needs_key"],
                "missing": ui_counts["missing"],
                "checked_at": result.get("checked_at"),
            })
        )

    @router.post("/api/doctor")
    def run_doctor(payload: Optional[DoctorRequest] = Body(default=None)) -> Any:
        provision = bool(payload.provision) if payload is not None else False
        if provision and os.environ.get("AI_OSINT_HUB_ENABLE_WEB_PROVISION") != "1":
            return JSONResponse(
                _error_payload(
                    "web provisioning is disabled; set AI_OSINT_HUB_ENABLE_WEB_PROVISION=1 "
                    "or run `python -m hub.cli doctor --provision`"
                ),
                status_code=403,
            )
        try:
            result = svc.doctor(provision=provision)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"doctor failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/credentials")
    def get_credentials() -> Any:
        try:
            result = svc.credentials()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"credentials read failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/credentials")
    def post_credentials(payload: CredentialsRequest) -> Any:
        data = {
            key: value
            for key, value in payload.model_dump().items()
            if value is not None and str(value).strip()
        }
        if not data:
            raise HTTPException(status_code=400, detail="no credential values supplied")
        try:
            result = svc.set_credentials(data)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"credential save failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(result))

    @router.delete("/api/credentials/{provider}")
    def delete_credential(provider: str) -> Any:
        result = svc.delete_credential(provider)
        if isinstance(result, dict) and result.get("status") == "error":
            raise HTTPException(status_code=400, detail="; ".join(result.get("errors", ["invalid provider"])))
        return JSONResponse(jsonable_encoder(result))

    @router.post("/api/credentials/{provider}/test")
    def test_credential(provider: str) -> Any:
        result = svc.test_credential(provider)
        if isinstance(result, dict) and result.get("status") == "error":
            raise HTTPException(status_code=400, detail="; ".join(result.get("errors", ["invalid provider"])))
        return JSONResponse(jsonable_encoder(result))

    return router
