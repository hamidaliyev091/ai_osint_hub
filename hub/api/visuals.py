"""Visual forensics upload, consent-gated reverse-image search, and safe media endpoints."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse

from hub.api.deps import (
    MAX_VISUAL_UPLOAD_BYTES,
    ReverseImageRequest,
    _call,
    _call_maybe_async,
    _error_payload,
    _investigation_exists,
    _resolve_media_file,
    _text,
    _value,
    read_limited_upload,
)
from hub.service import InvestigationService
from hub.tools.visual_harvester import validate_image_bytes


def build_visuals_router(svc: InvestigationService) -> APIRouter:
    router = APIRouter()

    @router.get("/api/investigations/{target_id}/visuals")
    async def get_investigation_visuals(target_id: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        try:
            result = await _call_maybe_async(svc.visuals, target_id)
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"visuals failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            if "not found" in message.lower():
                raise HTTPException(status_code=404, detail=message)
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(_value(result, 1500)))

    @router.post("/api/investigations/{target_id}/visuals/upload")
    async def post_upload_visual(
        target_id: str,
        file: UploadFile = File(...),
        source_label: str = Form("uploaded"),
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        raw_bytes = await read_limited_upload(file, MAX_VISUAL_UPLOAD_BYTES, label="uploaded image")
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="empty image file")
        content_type = (file.content_type or "").lower()
        if content_type and not (
            content_type.startswith("image/") and "svg" not in content_type
        ):
            raise HTTPException(status_code=400, detail=f"unsupported image content-type: {content_type}")
        ok, reason, _fmt, _ext = validate_image_bytes(raw_bytes)
        if not ok:
            raise HTTPException(status_code=400, detail=reason or "invalid image data")
        orig_name = Path(file.filename or "upload.png").name
        clean_label = _text(source_label or "uploaded", 60) or "uploaded"
        try:
            result = await asyncio.to_thread(
                _call,
                svc.upload_visual,
                target_id,
                orig_name,
                raw_bytes,
                source_label=clean_label,
            )
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"visual upload failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", [])) or "upload rejected"
            raise HTTPException(status_code=400, detail=message)
        return JSONResponse(jsonable_encoder(_value(result, 1500)))

    @router.post("/api/investigations/{target_id}/visuals/reverse-search")
    async def post_reverse_image_search(
        target_id: str,
        payload: ReverseImageRequest,
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        if not payload.allow_external_upload:
            raise HTTPException(
                status_code=403,
                detail="allow_external_upload=true is required for external reverse-image search",
            )
        try:
            result = await asyncio.to_thread(
                _call,
                svc.reverse_image_search,
                target_id,
                payload.media_filename,
                provider=payload.provider,
                allow_external_upload=bool(payload.allow_external_upload),
            )
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"reverse-image search failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if isinstance(result, dict) and result.get("status") == "error":
            message = "; ".join(str(err) for err in result.get("errors", []))
            low = message.lower()
            if "not found" in low:
                raise HTTPException(status_code=404, detail=message)
            if "consent" in low or "blocked" in low or "disabled" in low or "configured" in low:
                raise HTTPException(status_code=403, detail=message)
            raise HTTPException(status_code=400, detail=message or "reverse-image search failed")
        return JSONResponse(jsonable_encoder(_value(result, 1500)))

    @router.get("/api/investigations/{target_id}/media/{filename}")
    def get_investigation_media(target_id: str, filename: str) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        resolved, media_type = _resolve_media_file(svc, target_id, filename)
        return FileResponse(
            path=str(resolved),
            media_type=media_type,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "private, max-age=300",
            },
        )

    return router
