"""AI assistant configuration, reflection, and remote media analysis endpoints."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Body, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from hub.api.deps import (
    AIConfigRequest,
    MediaAnalyzeRequest,
    ReflectRequest,
    _call_maybe_async,
    _error_payload,
    _import_ai_layer,
    _investigation_exists,
    _value,
)
from hub.models import ScopeConfig
from hub.service import InvestigationService


def _infer_ai_mode(payload: dict[str, Any]) -> str:
    mode = str(payload.get("mode") or "").strip().lower()
    if mode in {"off", "local_embedded", "ollama", "cloud"}:
        return mode
    enabled = bool(payload.get("enabled"))
    provider = str(payload.get("provider") or "disabled").strip().lower()
    if not enabled or provider == "disabled":
        return "off"
    if provider == "local_embedded":
        return "local_embedded"
    if provider in {"ollama", "lmstudio"}:
        return "ollama"
    return "cloud"


def build_ai_router(svc: InvestigationService) -> APIRouter:
    router = APIRouter()

    @router.get("/api/ai/status")
    async def get_ai_status(probe_local: bool = False) -> Any:
        ai_layer = _import_ai_layer()
        if ai_layer is None or not hasattr(ai_layer, "get_ai_status"):
            return JSONResponse({
                "status": "unavailable",
                "enabled": False,
                "mode": "off",
                "provider": "disabled",
                "available": False,
                "providers": {},
            })
        try:
            result = await _call_maybe_async(ai_layer.get_ai_status, probe_local=probe_local)
            if isinstance(result, dict) and "mode" not in result:
                result["mode"] = _infer_ai_mode(result)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"ai status failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.post("/api/ai/config")
    async def post_ai_config(payload: AIConfigRequest) -> Any:
        ai_layer = _import_ai_layer()
        if ai_layer is None or not hasattr(ai_layer, "update_ai_config"):
            return JSONResponse(
                {"status": "unavailable", "errors": ["AI subsystem not available"]},
                status_code=503,
            )
        data = payload.model_dump(exclude_none=True)
        mode_val = str(data.get("mode") or "").strip().lower()
        if mode_val == "off":
            data["enabled"] = False
            data.setdefault("provider", "disabled")
            data.setdefault("preset", "disabled")
        elif mode_val == "local_embedded":
            data["enabled"] = True
            if not data.get("provider") or data.get("provider") == "disabled":
                has_le = any(
                    getattr(m, "value", "") == "local_embedded"
                    for m in getattr(getattr(ai_layer, "AIProviderKind", object), "__members__", {}).values()
                )
                if has_le:
                    data["provider"] = "local_embedded"
                else:
                    return JSONResponse(
                        _error_payload("local_embedded provider requires fastembed backend"),
                        status_code=400,
                    )
        elif mode_val == "ollama":
            data["enabled"] = True
            if not data.get("provider") or data.get("provider") in {"disabled", "local_embedded"}:
                data["provider"] = "ollama"
        elif mode_val == "cloud":
            data["enabled"] = True
            if data.get("provider") not in {"gemini", "deepseek", "openai_compat"}:
                data["provider"] = (
                    "deepseek" if data.get("deepseek_api_key")
                    else ("openai_compat" if data.get("openai_api_key") else "gemini")
                )
        prov = str(data.get("provider") or "").strip().lower()
        if data.get("model"):
            model_field = {
                "ollama": "ollama_model",
                "lmstudio": "lmstudio_model",
                "gemini": "gemini_model",
                "deepseek": "deepseek_model",
                "openai_compat": "openai_model",
            }.get(prov or "ollama")
            if model_field and model_field not in data:
                data[model_field] = data.pop("model")
        if data.get("vision_model") and "ollama_vision_model" not in data:
            data["ollama_vision_model"] = data.pop("vision_model")
        if data.get("base_url"):
            url_field = {
                "ollama": "ollama_host",
                "lmstudio": "lmstudio_base_url",
                "gemini": "gemini_base_url",
                "deepseek": "deepseek_base_url",
                "openai_compat": "openai_base_url",
            }.get(prov or "ollama")
            if url_field and url_field not in data:
                data[url_field] = data.pop("base_url")
        if data.get("api_key"):
            key_field = {
                "gemini": "gemini_api_key",
                "deepseek": "deepseek_api_key",
                "openai_compat": "openai_api_key",
            }.get(prov)
            if key_field and key_field not in data:
                data[key_field] = data.pop("api_key")
        try:
            result = await _call_maybe_async(ai_layer.update_ai_config, data)
            if isinstance(result, dict) and "mode" not in result:
                result["mode"] = _infer_ai_mode(result)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"ai config failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.post("/api/investigations/{target_id}/reflect")
    async def post_reflect(
        target_id: str,
        payload: Optional[ReflectRequest] = Body(default=None),
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        ai_layer = _import_ai_layer()
        if ai_layer is None or not hasattr(ai_layer, "run_case_reflection"):
            return JSONResponse(
                {"status": "unavailable", "target_id": target_id, "errors": ["AI reflection subsystem not available"]},
                status_code=503,
            )
        provider_override = payload.provider_override if payload is not None else None
        store = svc.engine().open_store(target_id)
        try:
            result = await _call_maybe_async(
                ai_layer.run_case_reflection,
                store,
                target_id,
                provider_override=provider_override,
            )
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"reflection failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        finally:
            store.close()
        return JSONResponse(jsonable_encoder(_value(result, 2000)))

    @router.post("/api/media/analyze")
    async def post_media_analyze(payload: MediaAnalyzeRequest) -> Any:
        url = (payload.url or "").strip()
        if not url:
            raise HTTPException(status_code=400, detail="url is required")
        ai_layer = _import_ai_layer()
        if ai_layer is None or not hasattr(ai_layer, "analyze_media_url"):
            return JSONResponse(
                {"status": "unavailable", "errors": ["Vision & media forensics subsystem not available"]},
                status_code=503,
            )
        scope = ScopeConfig()
        if payload.target_id:
            if not _investigation_exists(svc, payload.target_id):
                raise HTTPException(status_code=404, detail=f"investigation not found: {payload.target_id}")
            store = svc.engine().open_store(payload.target_id)
            try:
                inv = store.get_investigation(payload.target_id)
                if inv is not None:
                    scope = inv.config.scope
            finally:
                store.close()
        try:
            result = await _call_maybe_async(
                ai_layer.analyze_media_url,
                url,
                use_vlm=payload.use_vlm,
                scope=scope,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"media analysis failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 2000)))

    return router
