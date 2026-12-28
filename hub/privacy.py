"""Per-export redaction for reports and staged case copies. Never persist the mapping."""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any

from hub.models import EntityType
from hub.security.redaction import redact, scrub_proxy_credentials

_EMAIL_RE = re.compile(r"(?<![\w.%+'-])[\w.%+'-]+\s*(?:@|\[at\]|\(at\))\s*[\w-]+(?:\s*(?:\.|\[dot\]|\(dot\))\s*[\w-]+)+", re.I)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:"
    r"\+\d(?:[-. ()]*\d){6,14}"
    r"|(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}"
    r"|\d{10,15}"
    r")(?!\w)"
)
_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{12,}"
    r"|ghp_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AIza[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r")\b"
)

_GPS_COORDS_RE = re.compile(
    r"(?<!\d)[-+]?(?:[1-8]?\d(?:\.\d{2,})|90(?:\.0+)?)\s*,\s*[-+]?(?:180(?:\.0+)?|(?:1[0-7]\d|[1-9]?\d)(?:\.\d{2,}))(?!\d)"
)
_PROFILE_URL = re.compile(
    r"(?i)(?<![\w.-])(?:https?://)?(?:[\w.-]+\.)?(?:github\.com|gitlab\.com|gravatar\.com|githubusercontent\.com)/[^\s<>\"']+"
)
_HANDLE = re.compile(r"(?<!\w)@[\w.-]+")
_TIMEZONE = re.compile(r"(?i)\b(?:UTC|GMT)[+-]\d{1,2}(?::?\d{2})?(?:\s*\([^)\n]{1,100}\))?")
_ID = re.compile(r"(?:" + "|".join(t.value for t in EntityType) + r"):[0-9a-f]{16}(?![0-9a-f])")
LOCATION_KEYS = {"gps", "coords", "gps_coords", "location", "timezone", "time_zone", "city", "latitude", "longitude"}
HANDLE_KEYS = {"handle", "handles", "associated_handles", "username", "login", "profile_url", "avatar_url"}
PRIVATE_TYPES = {
    "person": "PERSON", "username": "HANDLE", "location": "LOCATION",
    "social_profile": "PROFILE", "email": "EMAIL", "phone": "PHONE",
}


def redact_pii_text(text: Any, *, person_names: tuple[str, ...] = ()) -> str:
    """Scrub registered secrets, API token patterns, emails, phones, GPS, and person names."""
    if text is None:
        return ""
    value = redact(str(text))
    if not value:
        return value
    value = _PROFILE_URL.sub("[REDACTED:PROFILE]", value)
    value = _TIMEZONE.sub("[REDACTED:LOCATION]", value)
    value = _TOKEN_RE.sub("[REDACTED:TOKEN]", value)
    value = _EMAIL_RE.sub("[REDACTED:EMAIL]", value)
    value = _HANDLE.sub("[REDACTED:HANDLE]", value)
    value = _GPS_COORDS_RE.sub("[REDACTED:LOCATION]", value)

    def _phone_sub(match: re.Match[str]) -> str:
        digits = sum(1 for ch in match.group(0) if ch.isdigit())
        if 7 <= digits <= 15:
            return "[REDACTED:PHONE]"
        return match.group(0)

    value = _PHONE_RE.sub(_phone_sub, value)
    for name in person_names:
        if name and len(name) >= 3:
            value = re.sub(
                r"(?i)(?<!\w)" + re.escape(name) + r"(?!\w)",
                "[REDACTED:PERSON]",
                value,
            )
    return value


class ExportRedaction:
    """Share opaque references and known private literals across one delivery."""

    def __init__(self) -> None:
        self._ids: dict[str, str] = {}
        self._used: set[str] = set()
        self._terms: dict[str, str] = {}
        self._matches: re.Pattern | None = None
        self._filenames: dict[str, str] = {}

    def entity_id(self, original: str, kind: str = "") -> str:
        if not original:
            return original
        if original not in self._ids:
            kind = kind or original.partition(":")[0]
            while True:
                token = f"{kind}:{secrets.token_hex(8)}"
                if token != original and token not in self._used and token not in self._ids:
                    break
            self._ids[original] = token
            self._used.add(token)
            if not _ID.fullmatch(original):
                self._terms[original.casefold()] = token
                self._matches = None
        return self._ids[original]

    def remember(self, value: Any, label: str) -> None:
        if isinstance(value, (tuple, list)):
            for item in value:
                self.remember(item, label)
        if not isinstance(value, str) or not value.strip():
            return
        text = value.strip().casefold()
        if text.startswith("[redacted:"):
            return
        terms = {text}
        if label == "PERSON":
            words = text.split()
            if len(words) > 1:
                terms.update(("".join(words), words[0][0] + words[-1], f"{words[-1]}, {words[0]}"))
        elif label == "LOCATION":
            terms.add(text.split(",")[0])
            if "(" in text:
                terms.add(text.split("(")[-1].rstrip(")").split(",")[0])
        elif label == "HANDLE":
            terms.add(text.lstrip("@"))
        for term in terms:
            if len(term) >= 3:
                self._terms[term] = f"[REDACTED:{label}]"
                self._matches = None

    def learn(self, data: Any) -> None:
        """Include spellings in metadata and attribute claims, even without a location entity."""
        if isinstance(data, list):
            for item in data:
                self.learn(item)
        if not isinstance(data, dict):
            return
        kind = data.get("type")
        if isinstance(kind, str) and kind in PRIVATE_TYPES:
            for key in ("value", "canonical_value", "display_value", "aliases", "raw_values"):
                self.remember(data.get(key), PRIVATE_TYPES[kind])
        for key, val in data.items():
            key = str(key).lower()
            if key in LOCATION_KEYS:
                self.remember(val, "LOCATION")
            elif key in HANDLE_KEYS:
                self.remember(val, "HANDLE")
            if isinstance(val, (dict, list)):
                self.learn(val)
        attr = str(data.get("predicate", "")).lower().removeprefix("has_attribute:")
        if attr in LOCATION_KEYS | HANDLE_KEYS:
            obj = data.get("object")
            if isinstance(obj, dict):
                self.remember(obj.get("literal"), "LOCATION" if attr in LOCATION_KEYS else "HANDLE")

    def text(self, value: Any) -> str:
        text = str(value) if value is not None else ""
        if text in self._ids:
            return self._ids[text]
        if _ID.fullmatch(text):
            return self.entity_id(text)
        text = _ID.sub(lambda m: self.entity_id(m[0]), text)
        text = redact_pii_text(scrub_proxy_credentials(text))
        if not self._terms:
            return text
        if self._matches is None:
            # Include punctuation and non-breaking spaces in multi-word person names.
            expressions = []
            for term in sorted(self._terms, key=len, reverse=True):
                if self._terms[term] == "[REDACTED:PERSON]" and " " in term:
                    expressions.append(r"[\s._-]+".join(map(re.escape, term.split())))
                else:
                    expressions.append(re.escape(term))
            self._matches = re.compile(r"(?<![^\W_])(?:" + "|".join(expressions) + r")(?![^\W_])", re.I)

        return self._matches.sub(lambda m: self._terms.get(m[0].casefold(), "[REDACTED:PERSON]"), text)

    def value(self, value: Any, key: str = "") -> Any:
        if value and key.lower() in LOCATION_KEYS:
            return "[REDACTED:LOCATION]"
        if value and key.lower() in HANDLE_KEYS:
            return "[REDACTED:HANDLE]"
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {self.text(k): self.value(v, str(k)) for k, v in value.items()}
        return value

    def json(self, raw: str, key: str = "") -> str:
        if not raw:
            return raw
        try:
            parsed = json.loads(raw)
        except ValueError:
            return self.text(raw)
        return json.dumps(self.value(parsed, key), ensure_ascii=False)

    def filename(self, name: str) -> str:
        if name not in self._filenames:
            clean = name if self.text(name) == name else secrets.token_hex(16) + Path(name).suffix
            self._filenames[name] = clean
        return self._filenames[name]


def redact_pii_json(raw_json: str, *, person_names: tuple[str, ...] = ()) -> str:
    privacy = ExportRedaction()
    privacy.remember(person_names, "PERSON")
    return privacy.json(raw_json)
