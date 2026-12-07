"""AI configuration management for ``hub.ai``.

Stores user-configured settings outside the repository at
``$AI_OSINT_HUB_HOME/ai_config.json`` (default ``~/.ai_osint_hub/ai_config.json``)
with 0600 permissions and atomic file replacement. Environment variables
override persisted values.

Security invariants:
* NEVER reads ``~/.dsh/.credentials.yaml``, ``~/.claude/.credentials.json``,
  or ``~/.codex/auth.json``.
* Registers all loaded API keys with :func:`hub.security.redaction.register_secret`.
* Never returns raw API keys from status or update helpers.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hub.ai.models import (
    AI_PRESETS_CATALOG,
    AIConfig,
    AIHardwarePreset,
    AIProviderKind,
    AIStatusReport,
)
from hub.security.redaction import masked_preview, register_secret, unregister_secret

_LOCK = threading.RLock()
_REGISTERED_AI_SECRETS: dict[str, str] = {}

_BOOL_TRUE = {"1", "true", "yes", "on"}
_BOOL_FALSE = {"0", "false", "no", "off"}

_ENV_SECRET_MAP = (
    ("GEMINI_API_KEY", "gemini_api_key", "ai_gemini"),
    ("DEEPSEEK_API_KEY", "deepseek_api_key", "ai_deepseek"),
    ("OPENAI_API_KEY", "openai_api_key", "ai_openai"),
)


def ai_config_path() -> Path:
    """Return ``$AI_OSINT_HUB_HOME/ai_config.json`` (outside repository)."""
    home = os.environ.get("AI_OSINT_HUB_HOME")
    base = Path(home).expanduser() if home else Path.home() / ".ai_osint_hub"
    return (base / "ai_config.json").resolve()


def _parse_bool(raw: Any) -> bool | None:
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if text in _BOOL_TRUE:
        return True
    if text in _BOOL_FALSE:
        return False
    return None


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _read_config_file() -> dict[str, Any]:
    path = ai_config_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    # Support both flat config JSON and {"version": 1, "config": {...}}
    if isinstance(data.get("config"), dict):
        return dict(data["config"])
    return dict(data)


def _register_ai_secrets(config: AIConfig) -> None:
    """Register loaded AI secrets with redaction without clearing vault secrets."""
    with _LOCK:
        for field_name, label in (
            ("gemini_api_key", "ai_gemini"),
            ("deepseek_api_key", "ai_deepseek"),
            ("openai_api_key", "ai_openai"),
        ):
            new_val = (getattr(config, field_name, "") or "").strip()
            old_val = _REGISTERED_AI_SECRETS.get(field_name, "")
            if old_val and old_val != new_val:
                unregister_secret(old_val)
                _REGISTERED_AI_SECRETS.pop(field_name, None)
            if new_val:
                register_secret(new_val, label)
                _REGISTERED_AI_SECRETS[field_name] = new_val


def load_ai_config(*, register_secrets: bool = True) -> AIConfig:
    """Load AI configuration from ``ai_config.json`` with env overrides."""
    raw = _read_config_file()

    env_enabled = _parse_bool(os.environ.get("AI_OSINT_AI_ENABLED"))
    if env_enabled is not None:
        raw["enabled"] = env_enabled

    env_provider = (os.environ.get("AI_OSINT_AI_PROVIDER") or "").strip().lower()
    if env_provider:
        try:
            raw["provider"] = AIProviderKind(env_provider).value
        except ValueError:
            pass

    for env_key, field_name in (
        ("OLLAMA_HOST", "ollama_host"),
        ("LMSTUDIO_BASE_URL", "lmstudio_base_url"),
        ("OPENAI_BASE_URL", "openai_base_url"),
    ):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            raw[field_name] = val

    for env_key, field_name, _ in _ENV_SECRET_MAP:
        val = (os.environ.get(env_key) or "").strip()
        if val:
            raw[field_name] = val

    # Validate safely; fall back to defaults if file is malformed.
    try:
        config = AIConfig.model_validate(raw)
    except Exception:  # noqa: BLE001
        config = AIConfig()

    if register_secrets:
        _register_ai_secrets(config)
    return config


def save_ai_config(config: AIConfig) -> AIConfig:
    """Persist ``AIConfig`` atomically with 0600 permissions."""
    payload = {
        "version": 1,
        "updated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "config": config.model_dump(mode="json"),
    }
    _atomic_write_json(ai_config_path(), payload)
    _register_ai_secrets(config)
    return config


def _model_is_installed(required: str, installed: list[str]) -> bool:
    req = (required or "").strip()
    if not req:
        return True
    installed_set = {m.strip() for m in installed if m and m.strip()}
    if req in installed_set:
        return True
    if ":" not in req and f"{req}:latest" in installed_set:
        return True
    return False


def _required_ollama_models(config: AIConfig) -> list[str]:
    if config.provider != AIProviderKind.OLLAMA and config.preset not in {
        AIHardwarePreset.CPU_LIGHT,
        AIHardwarePreset.VRAM_8GB,
        AIHardwarePreset.VRAM_16GB_PLUS,
    }:
        return []
    candidates = [config.ollama_model]
    if config.vision_enabled and config.ollama_vision_model:
        candidates.append(config.ollama_vision_model)
    if config.ollama_embedding_model:
        candidates.append(config.ollama_embedding_model)
    unique: list[str] = []
    for item in candidates:
        name = (item or "").strip()
        if name and name not in unique:
            unique.append(name)
    return unique


def build_status_report(
    config: AIConfig,
    *,
    local_probes: dict[str, Any] | None = None,
) -> AIStatusReport:
    """Build a secret-redacted :class:`AIStatusReport` from ``config``."""
    probes = dict(local_probes or {})
    installed_models: list[str] = []
    for probe_key in ("ollama", "lmstudio"):
        probe = probes.get(probe_key)
        if isinstance(probe, dict) and isinstance(probe.get("models"), list):
            for name in probe["models"]:
                text = str(name or "").strip()
                if text and text not in installed_models:
                    installed_models.append(text)

    required_models = _required_ollama_models(config)
    if "ollama" in probes:
        ollama_installed = [
            str(m).strip()
            for m in (probes["ollama"].get("models") or [])
            if str(m).strip()
        ]
        missing_models = [
            m for m in required_models if not _model_is_installed(m, ollama_installed)
        ]
    else:
        missing_models = list(required_models)
    pull_commands = [f"ollama pull {m}" for m in missing_models]

    effective_num_ctx = (
        config.num_ctx
        if "num_ctx" in config.model_fields_set or config.ollama_num_ctx == 8192
        else config.ollama_num_ctx
    )
    effective_keep_alive = (
        config.keep_alive
        if "keep_alive" in config.model_fields_set or config.ollama_keep_alive == "5m"
        else config.ollama_keep_alive
    )

    from hub.ai.embeddings import fastembed_availability

    active = bool(config.enabled and config.provider != AIProviderKind.DISABLED)
    embedded_info = fastembed_availability()
    return AIStatusReport(
        enabled=config.enabled,
        mode=config.mode,
        preset=config.preset,
        provider=config.provider,
        active=active,
        config_path=str(ai_config_path()),
        vision_enabled=config.vision_enabled,
        reflection_enabled=config.reflection_enabled,
        num_ctx=effective_num_ctx,
        keep_alive=effective_keep_alive,
        models={
            "local_embedded": config.local_embedded_text_model,
            "local_embedded_vision": config.local_embedded_vision_model,
            "ollama": config.ollama_model,
            "ollama_vision": config.ollama_vision_model,
            "ollama_embedding": config.ollama_embedding_model,
            "lmstudio": config.lmstudio_model,
            "gemini": config.gemini_model,
            "deepseek": config.deepseek_model,
            "openai_compat": config.openai_model,
        },
        endpoints={
            "ollama": config.ollama_host,
            "lmstudio": config.lmstudio_base_url,
            "gemini": config.gemini_base_url,
            "deepseek": config.deepseek_base_url,
            "openai_compat": config.openai_base_url,
        },
        credentials={
            "gemini": {
                "configured": bool(config.gemini_api_key.strip()),
                "masked": masked_preview(config.gemini_api_key),
            },
            "deepseek": {
                "configured": bool(config.deepseek_api_key.strip()),
                "masked": masked_preview(config.deepseek_api_key),
            },
            "openai_compat": {
                "configured": bool(config.openai_api_key.strip()),
                "masked": masked_preview(config.openai_api_key),
            },
        },
        local_probes=probes,
        local_embedded=embedded_info,
        hardware_profile={
            "preset": config.preset.value,
            "mode": config.mode,
            "target_vram_gb": 8,
            "target_ram_gb": 32,
            "num_ctx": effective_num_ctx,
            "keep_alive": effective_keep_alive,
            "ollama_num_ctx": config.ollama_num_ctx,
            "ollama_keep_alive": config.ollama_keep_alive,
        },
        presets_catalog={k: dict(v) for k, v in AI_PRESETS_CATALOG.items()},
        installed_models=installed_models,
        missing_models=missing_models,
        pull_commands=pull_commands,
    )


def _apply_preset_defaults(persisted: dict[str, Any], preset: AIHardwarePreset, explicit_provider: str | None) -> None:
    spec = AI_PRESETS_CATALOG[preset.value]
    persisted["preset"] = preset.value
    persisted["enabled"] = spec["enabled"]
    persisted["vision_enabled"] = spec["vision_enabled"]
    persisted["num_ctx"] = spec["num_ctx"]
    persisted["ollama_num_ctx"] = spec["num_ctx"]
    persisted["keep_alive"] = spec["keep_alive"]
    persisted["ollama_keep_alive"] = spec["keep_alive"]

    if preset == AIHardwarePreset.CLOUD_BYOK:
        current_prov = str(persisted.get("provider") or "").strip().lower()
        if explicit_provider:
            persisted["provider"] = explicit_provider
        elif current_prov in {"gemini", "deepseek", "openai_compat"}:
            persisted["provider"] = current_prov
        else:
            persisted["provider"] = spec["provider"]
    else:
        persisted["provider"] = spec["provider"]

    if preset in {
        AIHardwarePreset.CPU_LIGHT,
        AIHardwarePreset.VRAM_8GB,
        AIHardwarePreset.VRAM_16GB_PLUS,
    }:
        persisted["ollama_model"] = spec["text_model"]
        persisted["ollama_vision_model"] = spec["vision_model"]
        persisted["ollama_embedding_model"] = spec["embedding_model"]


def update_ai_config(data: dict[str, Any]) -> dict[str, Any]:
    """Update persisted AI settings and return the sanitized status dict."""
    if not isinstance(data, dict):
        raise ValueError("AI config update payload must be a JSON object")

    persisted = _read_config_file()
    updates = dict(data)

    for bool_key in ("enabled", "vision_enabled", "reflection_enabled"):
        if bool_key in updates:
            parsed = _parse_bool(updates[bool_key])
            if parsed is not None:
                updates[bool_key] = parsed

    explicit_provider: str | None = None
    if "provider" in updates and updates["provider"] is not None:
        explicit_provider = AIProviderKind(str(updates["provider"]).strip().lower()).value
        updates["provider"] = explicit_provider

    # Apply hardware preset defaults FIRST so explicit overrides in the same payload win.
    if "preset" in updates and updates["preset"] is not None:
        preset_enum = AIHardwarePreset(str(updates["preset"]).strip().lower())
        _apply_preset_defaults(persisted, preset_enum, explicit_provider)

    # Apply explicit 4-mode switch if supplied ("off" | "local_embedded" | "ollama" | "cloud").
    if "mode" in updates and updates["mode"] is not None:
        mode_val = str(updates["mode"]).strip().lower()
        if mode_val not in {"off", "local_embedded", "ollama", "cloud"}:
            raise ValueError(f"Unsupported AI mode: {mode_val!r}")
        updates["mode"] = mode_val
        if mode_val == "off":
            persisted["enabled"] = False
            persisted["provider"] = AIProviderKind.DISABLED.value
            persisted["preset"] = AIHardwarePreset.DISABLED.value
        elif mode_val == "local_embedded":
            persisted["enabled"] = True
            if not explicit_provider:
                persisted["provider"] = AIProviderKind.LOCAL_EMBEDDED.value
        elif mode_val == "ollama":
            persisted["enabled"] = True
            if not explicit_provider and str(persisted.get("provider") or "") not in {"ollama", "lmstudio"}:
                persisted["provider"] = AIProviderKind.OLLAMA.value
        elif mode_val == "cloud":
            persisted["enabled"] = True
            if not explicit_provider and str(persisted.get("provider") or "") not in {"gemini", "deepseek", "openai_compat"}:
                if persisted.get("gemini_api_key"):
                    persisted["provider"] = AIProviderKind.GEMINI.value
                elif persisted.get("deepseek_api_key"):
                    persisted["provider"] = AIProviderKind.DEEPSEEK.value
                elif persisted.get("openai_api_key"):
                    persisted["provider"] = AIProviderKind.OPENAI_COMPAT.value
                else:
                    persisted["provider"] = AIProviderKind.GEMINI.value

    allowed_fields = set(AIConfig.model_fields)
    for key, value in updates.items():
        if key not in allowed_fields:
            continue
        if key.endswith("_api_key"):
            text = str(value or "").strip()
            # Ignore empty/masked sentinel updates unless explicitly cleared with ""
            if value == "":
                persisted[key] = ""
            elif text and "…" not in text:
                persisted[key] = text
        elif value is not None:
            persisted[key] = value

    # Keep num_ctx/ollama_num_ctx and keep_alive/ollama_keep_alive synchronized.
    if updates.get("num_ctx") is not None:
        persisted["ollama_num_ctx"] = updates["num_ctx"]
    elif updates.get("ollama_num_ctx") is not None:
        persisted["num_ctx"] = updates["ollama_num_ctx"]

    if updates.get("keep_alive") is not None:
        persisted["ollama_keep_alive"] = updates["keep_alive"]
    elif updates.get("ollama_keep_alive") is not None:
        persisted["keep_alive"] = updates["ollama_keep_alive"]

    # Map generic shorthand overrides (model/vision_model/embedding_model/base_url/api_key)
    target_provider = str(persisted.get("provider") or "disabled").strip().lower()
    if updates.get("model"):
        model_val = str(updates["model"]).strip()
        if target_provider == "ollama":
            persisted["ollama_model"] = model_val
        elif target_provider == "lmstudio":
            persisted["lmstudio_model"] = model_val
        elif target_provider == "gemini":
            persisted["gemini_model"] = model_val
        elif target_provider == "deepseek":
            persisted["deepseek_model"] = model_val
        elif target_provider == "openai_compat":
            persisted["openai_model"] = model_val
    if updates.get("vision_model") is not None:
        vm_val = str(updates["vision_model"]).strip()
        if target_provider == "ollama":
            persisted["ollama_vision_model"] = vm_val
        elif target_provider == "lmstudio":
            persisted["lmstudio_vision_model"] = vm_val
        elif target_provider == "openai_compat":
            persisted["openai_vision_model"] = vm_val
    if updates.get("embedding_model") is not None:
        em_val = str(updates["embedding_model"]).strip()
        if target_provider == "ollama":
            persisted["ollama_embedding_model"] = em_val
        elif target_provider == "lmstudio":
            persisted["lmstudio_embedding_model"] = em_val
        elif target_provider == "openai_compat":
            persisted["openai_embedding_model"] = em_val
    if updates.get("base_url"):
        bu_val = str(updates["base_url"]).strip()
        if target_provider == "ollama":
            persisted["ollama_host"] = bu_val
        elif target_provider == "lmstudio":
            persisted["lmstudio_base_url"] = bu_val
        elif target_provider == "gemini":
            persisted["gemini_base_url"] = bu_val
        elif target_provider == "deepseek":
            persisted["deepseek_base_url"] = bu_val
        elif target_provider == "openai_compat":
            persisted["openai_base_url"] = bu_val
    if "api_key" in updates and updates["api_key"] is not None:
        ak_raw = str(updates["api_key"])
        ak_val = ak_raw.strip()
        if target_provider in {"gemini", "deepseek", "openai_compat"}:
            ak_field = "openai_api_key" if target_provider == "openai_compat" else f"{target_provider}_api_key"
            if ak_raw == "":
                persisted[ak_field] = ""
            elif ak_val and "…" not in ak_val:
                persisted[ak_field] = ak_val

    # If enabling with no provider yet, default to local Ollama offline profile.
    if persisted.get("enabled") and persisted.get("provider", "disabled") == "disabled":
        if "provider" not in updates:
            persisted["provider"] = AIProviderKind.OLLAMA.value

    # Ensure mode stays synchronized when enabled/provider/preset changed without mode.
    if "mode" not in updates:
        persisted.pop("mode", None)

    new_config = AIConfig.model_validate(persisted)
    from hub.ai.providers import validate_provider_url

    for field_name, allow_loopback in (
        ("ollama_host", True),
        ("lmstudio_base_url", True),
        ("gemini_base_url", False),
        ("deepseek_base_url", False),
        ("openai_base_url", False),
    ):
        if field_name in updates or any(k in updates for k in ("base_url",)):
            ok_url, reason = validate_provider_url(
                getattr(new_config, field_name), allow_loopback=allow_loopback, check_dns=False
            )
            if not ok_url:
                raise ValueError(reason)
    save_ai_config(new_config)
    effective = load_ai_config()
    return build_status_report(effective).model_dump(mode="json")


__all__ = [
    "ai_config_path",
    "load_ai_config",
    "save_ai_config",
    "build_status_report",
    "update_ai_config",
]
