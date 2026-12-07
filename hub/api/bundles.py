"""Demo seeding, portable .osintcase.zip bundles, and MCP setup snippet routes."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
from typing import Any, Optional

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response

from hub.api.deps import (
    MAX_BUNDLE_JSON_BYTES,
    MAX_BUNDLE_UPLOAD_BYTES,
    DemoRequest,
    _call,
    _error_payload,
    _investigation_exists,
    _value,
    read_limited_body,
)
from hub.service import InvestigationService


def build_bundles_router(svc: InvestigationService) -> APIRouter:
    router = APIRouter()

    @router.post("/api/demo")
    async def post_demo(payload: Optional[DemoRequest] = Body(default=None)) -> Any:
        overwrite = bool(payload.overwrite) if payload is not None else True
        try:
            result = await asyncio.to_thread(_call, svc.seed_demo, overwrite=overwrite)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"demo seed failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/investigations/{target_id}/bundle")
    async def get_investigation_bundle(
        target_id: str,
        redact_pii: bool = False,
        keep_stripped_media: bool = False,
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            exported = await asyncio.to_thread(
                _call,
                svc.export_bundle,
                target_id,
                redact_pii=redact_pii,
                keep_stripped_media=keep_stripped_media,
            )
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"bundle export failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if not isinstance(exported, tuple) or len(exported) != 2:
            return JSONResponse(_error_payload("bundle export returned unexpected payload"), status_code=500)
        zip_bytes, manifest = exported
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_id).strip("._") or "case"
        filename = f"{safe_id}.osintcase.zip"
        return Response(
            content=bytes(zip_bytes),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Bundle-Target-Id": safe_id,
                "X-Bundle-Redacted": "true" if (manifest or {}).get("redacted", redact_pii) else "false",
            },
        )

    @router.post("/api/bundles/import")
    async def post_import_bundle(
        request: Request,
        overwrite: bool = False,
        target_id: Optional[str] = None,
    ) -> Any:
        content_type = (request.headers.get("content-type") or "").lower()
        new_target_id: Optional[str] = target_id
        effective_overwrite = bool(overwrite)

        if "application/json" in content_type:
            body_bytes = await read_limited_body(request, MAX_BUNDLE_JSON_BYTES, label="bundle payload")
            try:
                data = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(status_code=400, detail=f"invalid JSON body: {exc}")
            if not isinstance(data, dict):
                raise HTTPException(status_code=400, detail="JSON body must be an object")
            b64 = data.get("data_base64")
            if not isinstance(b64, str) or not b64.strip():
                raise HTTPException(status_code=400, detail="data_base64 is required")
            b64_clean = b64.strip()
            if "," in b64_clean and b64_clean.lower().startswith("data:"):
                b64_clean = b64_clean.split(",", 1)[1].strip()
            try:
                zip_bytes = base64.b64decode(b64_clean, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise HTTPException(status_code=400, detail=f"invalid base64 bundle data: {exc}")
            if "overwrite" in data and data["overwrite"] is not None:
                effective_overwrite = bool(data["overwrite"])
            if data.get("new_target_id"):
                new_target_id = str(data["new_target_id"])
            elif data.get("target_id"):
                new_target_id = str(data["target_id"])
        else:
            zip_bytes = await read_limited_body(request, MAX_BUNDLE_UPLOAD_BYTES, label="bundle payload")

        if not zip_bytes:
            raise HTTPException(status_code=400, detail="empty bundle payload")
        if len(zip_bytes) > MAX_BUNDLE_UPLOAD_BYTES:
            raise HTTPException(status_code=400, detail="bundle exceeds 50 MiB limit")

        try:
            result = await asyncio.to_thread(
                _call,
                svc.import_bundle,
                zip_bytes,
                overwrite=effective_overwrite,
                new_target_id=new_target_id,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"bundle import failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/mcp-config")
    def get_mcp_config(client: str = "antigravity") -> Any:
        try:
            result = _call(svc.mcp_config, client)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"mcp-config failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if isinstance(result, dict) and result.get("status") == "error":
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(result))

    return router
