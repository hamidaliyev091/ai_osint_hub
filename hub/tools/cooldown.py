"""AIMD adaptive rate-limit & cooldown state cache (v3.0 Stage 3).

Replaces the legacy flat 24-hour global lockout with per-tool Additive Increase
/ Multiplicative Decrease (AIMD) backoff:
  * On HTTP 429 / 503 / Retry-After: halves ``current_rps`` (multiplicative
    decrease, floored at ``MIN_ADAPTIVE_RPS``) and sets a bounded cooldown window
    honoring ``Retry-After`` capped at ``MAX_RETRY_AFTER_SEC`` (3600s), defaulting
    to exponential backoff from ``DEFAULT_INITIAL_BACKOFF_SEC`` (30s).
  * On consecutive successes (``AIMD_RECOVERY_STREAK`` = 3): increases
    ``current_rps`` by +10% (capped at ``base_rps``) and reduces throttle depth.

Persisted at ``$AI_OSINT_HUB_HOME/rate_limit_cache.json`` so resets/auth updates
clear cached throttling cleanly.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

__all__ = [
    "MAX_RETRY_AFTER_SEC",
    "RATE_LIMIT_COOLDOWN_SEC",
    "DEFAULT_INITIAL_BACKOFF_SEC",
    "AIMD_DECAY_FACTOR",
    "AIMD_RECOVERY_FACTOR",
    "AIMD_RECOVERY_STREAK",
    "MIN_ADAPTIVE_RPS",
    "COOLDOWN_TOOLS",
    "cache_path",
    "record_throttle",
    "record_success",
    "effective_rps",
    "aimd_state",
    "mark_rate_limited",
    "is_cooling",
    "cooled_tool_ids",
    "active_cooldowns",
    "reset_cache",
    "clear_tools",
]

MAX_RETRY_AFTER_SEC = 3600
RATE_LIMIT_COOLDOWN_SEC = MAX_RETRY_AFTER_SEC
DEFAULT_INITIAL_BACKOFF_SEC = 30
AIMD_DECAY_FACTOR = 0.5
AIMD_RECOVERY_FACTOR = 1.10
AIMD_RECOVERY_STREAK = 3
MIN_ADAPTIVE_RPS = 0.05

#: API-backed tools tracked for rate-limit adaptation across runs.
COOLDOWN_TOOLS = frozenset({
    "hunter_lookup",
    "censys_lookup",
    "shodan_lookup",
    "virustotal_lookup",
    "cve_enrich",
    "urlscan_lookup",
    "greynoise_lookup",
    "abuseipdb_lookup",
    "otx_lookup",
})
_LOCK = threading.RLock()
_MEMORY: dict[str, dict[str, Any]] | None = None


def cache_path() -> Path:
    home = os.environ.get("AI_OSINT_HUB_HOME")
    base = Path(home).expanduser() if home else Path.home() / ".ai_osint_hub"
    return (base / "rate_limit_cache.json").resolve()


def _normalize_entry(raw: Any, now: float) -> dict[str, Any] | None:
    if isinstance(raw, (int, float)):
        exp = float(raw)
        if exp <= now:
            return None
        return {
            "expires_at": exp,
            "current_rps": None,
            "base_rps": None,
            "consecutive_throttles": 1,
            "success_streak": 0,
            "last_wait_sec": max(1.0, exp - now),
        }
    if not isinstance(raw, dict):
        return None
    exp = float(raw.get("expires_at") or 0.0)
    cur_rps = raw.get("current_rps")
    base_rps = raw.get("base_rps")
    throttles = int(raw.get("consecutive_throttles") or 0)
    streak = int(raw.get("success_streak") or 0)
    last_wait = float(raw.get("last_wait_sec") or 0.0)
    if exp <= now and cur_rps is None and throttles == 0:
        return None
    return {
        "expires_at": exp,
        "current_rps": float(cur_rps) if cur_rps is not None else None,
        "base_rps": float(base_rps) if base_rps is not None else None,
        "consecutive_throttles": max(0, throttles),
        "success_streak": max(0, streak),
        "last_wait_sec": max(0.0, last_wait),
    }


def _load() -> dict[str, dict[str, Any]]:
    global _MEMORY
    with _LOCK:
        if _MEMORY is not None:
            return _MEMORY
        values: dict[str, dict[str, Any]] = {}
        path = cache_path()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        now = time.time()
        if isinstance(raw, dict):
            aimd_raw = raw.get("aimd")
            if isinstance(aimd_raw, dict):
                for tool_id, entry in aimd_raw.items():
                    norm = _normalize_entry(entry, now)
                    if norm is not None:
                        values[str(tool_id).lower()] = norm
            tools_raw = raw.get("tools")
            if isinstance(tools_raw, dict):
                for tool_id, timestamp in tools_raw.items():
                    key = str(tool_id).lower()
                    if key not in values:
                        norm = _normalize_entry(timestamp, now)
                        if norm is not None:
                            values[key] = norm
        _MEMORY = values
        return values


def _save(values: dict[str, dict[str, Any]]) -> None:
    path = cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        active_tools = {
            tid: float(entry["expires_at"])
            for tid, entry in values.items()
            if float(entry.get("expires_at") or 0.0) > now
        }
        payload = {
            "version": 2,
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": active_tools,
            "aimd": values,
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def record_throttle(
    tool_id: str,
    *,
    retry_after: float | int | None = None,
    seconds: float | int | None = None,
    base_rps: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record a 429/503 throttle, halve effective RPS (AIMD), and set a bounded wait."""
    key = str(tool_id or "").strip().lower()
    if not key:
        return {}
    current = time.time() if now is None else float(now)
    with _LOCK:
        values = dict(_load())
        existing = dict(values.get(key) or {})
        eff_base = float(base_rps or existing.get("base_rps") or 1.0)
        eff_base = max(MIN_ADAPTIVE_RPS, eff_base)
        prev_rps = float(existing.get("current_rps") or eff_base)
        new_rps = max(MIN_ADAPTIVE_RPS, prev_rps * AIMD_DECAY_FACTOR)
        throttles = int(existing.get("consecutive_throttles") or 0) + 1

        if retry_after is not None:
            wait_sec = min(MAX_RETRY_AFTER_SEC, max(1, int(math.ceil(float(retry_after)))))
        elif seconds is not None:
            wait_sec = min(MAX_RETRY_AFTER_SEC, max(1, int(math.ceil(float(seconds)))))
        else:
            wait_sec = min(
                MAX_RETRY_AFTER_SEC,
                int(DEFAULT_INITIAL_BACKOFF_SEC * (2 ** min(throttles - 1, 7))),
            )

        entry = {
            "expires_at": current + wait_sec,
            "current_rps": round(new_rps, 6),
            "base_rps": round(eff_base, 6),
            "consecutive_throttles": throttles,
            "success_streak": 0,
            "last_wait_sec": wait_sec,
        }
        values[key] = entry
        global _MEMORY
        _MEMORY = values
        _save(values)
        return dict(entry)


def record_success(
    tool_id: str,
    *,
    base_rps: float | None = None,
    now: float | None = None,
) -> float:
    """Record a clean response; gradually restore RPS (+10% after streak)."""
    key = str(tool_id or "").strip().lower()
    if not key:
        return max(MIN_ADAPTIVE_RPS, float(base_rps or 1.0))
    current = time.time() if now is None else float(now)
    with _LOCK:
        values = dict(_load())
        existing = values.get(key)
        eff_base = float(base_rps or (existing.get("base_rps") if existing else None) or 1.0)
        eff_base = max(MIN_ADAPTIVE_RPS, eff_base)
        if existing is None:
            return eff_base

        prev_rps = float(existing.get("current_rps") or eff_base)
        throttles = int(existing.get("consecutive_throttles") or 0)
        streak = int(existing.get("success_streak") or 0) + 1
        new_rps = prev_rps

        if streak >= AIMD_RECOVERY_STREAK:
            new_rps = min(eff_base, prev_rps * AIMD_RECOVERY_FACTOR)
            streak = 0
            throttles = max(0, throttles - 1)

        exp = float(existing.get("expires_at") or 0.0)
        if exp <= current:
            exp = 0.0

        values[key] = {
            "expires_at": exp,
            "current_rps": round(new_rps, 6),
            "base_rps": round(eff_base, 6),
            "consecutive_throttles": throttles,
            "success_streak": streak,
            "last_wait_sec": 0.0,
        }
        global _MEMORY
        _MEMORY = values
        _save(values)
        return new_rps


def effective_rps(tool_id: str, default_rps: float) -> float:
    """Return current AIMD-adapted RPS for ``tool_id``, capped at ``default_rps``."""
    base = max(MIN_ADAPTIVE_RPS, float(default_rps or 1.0))
    key = str(tool_id or "").strip().lower()
    if not key:
        return base
    with _LOCK:
        entry = _load().get(key)
        if not entry or entry.get("current_rps") is None:
            return base
        return max(MIN_ADAPTIVE_RPS, min(base, float(entry["current_rps"])))


def aimd_state(tool_id: str) -> dict[str, Any]:
    """Return a copy of the stored AIMD limiter state for ``tool_id`` (if any)."""
    key = str(tool_id or "").strip().lower()
    with _LOCK:
        entry = _load().get(key)
        return dict(entry) if entry else {}


def mark_rate_limited(tool_id: str, *, seconds: int | None = None) -> None:
    """Record a bounded rate-limit cooldown + AIMD decay for ``tool_id``."""
    record_throttle(tool_id, seconds=seconds)


def is_cooling(tool_id: str, *, now: Optional[float] = None) -> bool:
    key = str(tool_id or "").strip().lower()
    if not key:
        return False
    current = time.time() if now is None else float(now)
    with _LOCK:
        values = _load()
        entry = values.get(key)
        if not entry:
            return False
        expires = float(entry.get("expires_at") or 0.0)
        if expires <= current:
            if expires > 0.0:
                entry["expires_at"] = 0.0
                _save(values)
            return False
        return True


def cooled_tool_ids(*, now: Optional[float] = None) -> set[str]:
    current = time.time() if now is None else float(now)
    with _LOCK:
        values = _load()
        changed = False
        cooled: set[str] = set()
        for tool_id, entry in values.items():
            expires = float(entry.get("expires_at") or 0.0)
            if expires > current:
                cooled.add(tool_id)
            elif expires > 0.0:
                entry["expires_at"] = 0.0
                changed = True
        if changed:
            _save(values)
        return cooled


def active_cooldowns() -> dict[str, float]:
    """Return tool -> remaining seconds for active cooldowns."""
    now = time.time()
    with _LOCK:
        values = _load()
        return {
            tool_id: round(max(0.0, float(entry.get("expires_at") or 0.0) - now), 1)
            for tool_id, entry in values.items()
            if float(entry.get("expires_at") or 0.0) > now
        }


def clear_tools(tool_ids: Iterable[str]) -> None:
    keys = {str(tool_id or "").strip().lower() for tool_id in tool_ids}
    with _LOCK:
        values = dict(_load())
        changed = False
        for key in keys:
            if key in values:
                values.pop(key, None)
                changed = True
        global _MEMORY
        _MEMORY = values
        if changed:
            _save(values)


def reset_cache() -> None:
    """Clear all in-memory and on-disk AIMD / rate-limit state."""
    global _MEMORY
    with _LOCK:
        _MEMORY = {}
        try:
            cache_path().unlink(missing_ok=True)
        except OSError:
            pass
