"""Per-export redaction for reports and staged case copies. Never persist the mapping."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from pathlib import Path
from typing import Any

from hub.models import EntityType
from hub.security.redaction import redact, scrub_proxy_credentials

_EMAIL_RE = re.compile(
    r"(?<![\w.%+'-])(?:[\w.+'-]|%(?!40|2540)[0-9a-f]{2})+"
    r"\s*(?:@|%40|%2540|\[at\]|\(at\))\s*"
    r"[\w-]+(?:\s*(?:\.|%2e|\[dot\]|\(dot\)|\[\.\]|\(\.\))\s*[\w-]+)+",
    re.I,
)
_ISO_DATE_PREFIX_RE = re.compile(
    r"^(?:19|20)\d{2}[-/.](?:0[1-9]|1[0-2])[-/.](?:0[1-9]|[12]\d|3[01])(?:\b|$)"
)
_CANONICAL_IPV4_RE = re.compile(
    r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"
)
_PHONE_RE = re.compile(
    r"(?<![\w-])(?:"
    r"\+\d{1,3}\.\d{2,3}\.\d{3}\.(?:\d{2}\.\d{2}|\d{4})(?!\.\d)"
    r"|\+\d(?:[-. ()]*\d){6,14}"
    r"|(?<!\d\.)0\d{2,3}\.\d{3}\.(?:\d{2}\.\d{2}|\d{4})(?!\.\d)"
    r"|(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}"
    r"|(?:\(\d{2,4}\)|\d{2,5})(?:[\s-]\d{2,6}){1,4}"
    r"|\d{10,15}"
    r")(?![\w:])"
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
    r"(?i)(?<![\w.-])(?:https?://)?(?:www\.)?(?:"
    r"(?:[\w.-]+\.)?(?:github\.com|gitlab\.com|gravatar\.com|githubusercontent\.com)/[^\s<>\"'\]\),;]+"
    r"|linkedin\.com/(?:in|pub)/[^\s<>\"'\]\),;]+"
    r"|(?:twitter\.com|x\.com|instagram\.com|facebook\.com|tiktok\.com|t\.me|keybase\.io)/[^\s<>\"'\]\),;]+"
    r"|reddit\.com/(?:u|user)/[^\s<>\"'\]\),;]+"
    r"|(?:medium\.com|mastodon\.social)/@[^\s<>\"'\]\),;]+"
    r"|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:github\.io|gitlab\.io)(?:/[^\s<>\"'\]\),;]*)?"
    r")"
)
_HONORIFIC_NAME_RE = re.compile(
    r"(?<!\w)(?:Mr|Mrs|Ms|Mx|Miss|Dr|Prof)\.?[\s\u00a0]+[A-Z][a-z]{2,}(?:[-'][A-Z][a-z]{2,})?"
    r"(?:[\s\u00a0]+[A-Z][a-z]{2,}(?:[-'][A-Z][a-z]{2,})?)?(?!\w)"
)
_INITIAL_NAME_RE = re.compile(
    r"(?<!\w)([A-Z])\.[\s\u00a0]+([A-Z][a-z]{2,}(?:[-'][A-Z][a-z]{2,})?)(?!\w)"
)
_INITIAL_SURNAME_STOPWORDS = frozenset({
    "the", "this", "that", "these", "those", "there", "here", "when", "where",
    "what", "which", "while", "however", "therefore", "also", "note", "see",
    "for", "from", "with", "without", "after", "before", "during", "under",
    "over", "into", "only", "all", "some", "none", "both", "each", "every",
    "any", "most", "more", "not", "yes", "but", "and", "yet", "still", "then",
    "thus", "since", "because", "although", "unless", "until", "findings",
    "summary", "section", "table", "record", "records", "evidence", "report",
    "source", "sources", "claims", "entity", "entities", "status", "scope",
})
_INITIAL_PRECEDING_LABELS = frozenset({
    "type", "class", "record", "option", "section", "appendix", "part", "grade",
    "tier", "phase", "stage", "group", "category", "plan", "point", "figure",
    "table", "case", "exhibit", "annex", "schedule", "item", "clause", "rule",
    "step", "level", "zone", "node", "host", "side", "claim",
})
_EXIF_INLINE_RE = re.compile(
    r"(?i)\b(exif_(?:artist|author|creator|owner|copyright|camera_owner|xpauthor)\s*[:=]\s*)"
    r"(?!\[REDACTED:)([^\n|;,]+)"
)
_HANDLE = re.compile(r"(?<!\w)@[\w.-]+")
_TIMEZONE = re.compile(r"(?i)\b(?:UTC|GMT)[+-]\d{1,2}(?::?\d{2})?(?:\s*\([^)\n]{1,100}\))?")
_ID = re.compile(r"(?:" + "|".join(t.value for t in EntityType) + r"):[0-9a-f]{16}(?![0-9a-f])")
_RECORD_ID = re.compile(
    r"(?<![A-Za-z0-9_])(claim|con|hyp|art|find|ins|obj|paudit|vis|vcorr|piv)_[0-9a-f]{16}(?![0-9a-f])"
)
_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")

LOCATION_KEYS = {"gps", "coords", "gps_coords", "location", "timezone", "time_zone", "city", "latitude", "longitude"}
HANDLE_KEYS = {"handle", "handles", "associated_handles", "username", "login", "profile_url", "avatar_url"}
EXIF_IDENTITY_KEYS = frozenset({
    "artist", "author", "creator", "owner", "owner_name", "camera_owner",
    "camera_owner_name", "copyright", "photographer", "byline", "by-line",
    "by_line", "writer", "xpauthor", "exif_artist", "exif_author",
    "exif_creator", "exif_owner", "exif_copyright", "exif_camera_owner",
    "exif_xpauthor",
})
DIGEST_KEYS = frozenset({
    "raw_output_sha256", "sha256", "cited_sha256", "invocation_params_hash",
    "param_hash", "params_sha256", "targets_sha256", "raw_upload_sha256",
    "stored_artifact_sha256", "phash", "dhash",
    "snapshot_fingerprint", "case_revision_fingerprint",
    "report_affecting_content_hash",
})
PATH_KEYS = frozenset({"local_file", "local_artifact", "raw_output_path"})
PRIVATE_TYPES = {
    "person": "PERSON", "username": "HANDLE", "location": "LOCATION",
    "social_profile": "PROFILE", "email": "EMAIL", "phone": "PHONE",
}


_PERSON_TOKEN_STOPWORDS = frozenset({
    "mr", "mrs", "ms", "mx", "dr", "prof", "miss", "sir", "madam", "rev",
    "user", "admin", "case", "test", "lead", "note", "file", "data",
    "info", "name", "link", "site", "host", "mail", "page", "post",
    "work", "team", "city", "bank", "corp", "unknown", "redacted",
    "person", "subject", "target", "source", "report", "review",
    "evidence", "claim", "entity", "status", "scope", "domain",
    "profile", "handle", "email", "phone", "location", "metadata",
    "artifact", "finding", "summary", "section", "record", "table",
})
_PERSON_SUFFIX_RE = r"(?:'s|\u2019s|[-\u2019']?[^\W\d_]{1,6})?"
_DEFANGED_SEP_RE = r"(?:\(dot\)|\[dot\]|\[\.\]|\(\.\)|%2e)"
_DEFANGED_PLAIN_LABEL_RE = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DEFANGED_REDACTED_LABEL_RE = r"[a-z0-9-]*\[REDACTED:(?:PERSON|HANDLE|PROFILE|EMAIL)\][a-z0-9-]*"
_DEFANGED_TAIL_LABEL_RE = r"(?:" + _DEFANGED_REDACTED_LABEL_RE + r"|" + _DEFANGED_PLAIN_LABEL_RE + r")"
_REDACTED_DEFANGED_DOMAIN_RE = re.compile(
    r"(?i)(?:https?://)?"
    r"(?:" + _DEFANGED_PLAIN_LABEL_RE + r"(?:\s*" + _DEFANGED_SEP_RE + r"\s*|\.))*"
    + _DEFANGED_REDACTED_LABEL_RE
    + r"(?:\s*" + _DEFANGED_SEP_RE + r"\s*" + _DEFANGED_TAIL_LABEL_RE + r")+",
)


def _eligible_person_tokens(name: str) -> list[str]:
    """Extract standalone PERSON name parts (>=4 chars, non-stopword) for suffix-aware scrubbing."""
    tokens: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[\s\u00a0-]+", name.strip().casefold()):
        cleaned = part.strip(".,;:'\"()[]{}")
        if len(cleaned) < 4 or cleaned in _PERSON_TOKEN_STOPWORDS or cleaned in seen:
            continue
        if not any(ch.isalpha() for ch in cleaned):
            continue
        seen.add(cleaned)
        tokens.append(cleaned)
    return tokens


def redact_pii_text(text: Any, *, person_names: tuple[str, ...] = ()) -> str:
    """Scrub registered secrets, API token patterns, emails, phones, GPS, and person names."""
    if text is None:
        return ""
    value = redact(str(text))
    if not value:
        return value
    value = _EXIF_INLINE_RE.sub(r"\1[REDACTED:METADATA]", value)
    value = _PROFILE_URL.sub("[REDACTED:PROFILE]", value)
    value = _TIMEZONE.sub("[REDACTED:LOCATION]", value)
    value = _TOKEN_RE.sub("[REDACTED:TOKEN]", value)
    value = _EMAIL_RE.sub("[REDACTED:EMAIL]", value)
    value = _HANDLE.sub("[REDACTED:HANDLE]", value)
    value = _GPS_COORDS_RE.sub("[REDACTED:LOCATION]", value)

    def _phone_sub(match: re.Match[str]) -> str:
        raw = match.group(0)
        if _ISO_DATE_PREFIX_RE.match(raw) or _CANONICAL_IPV4_RE.fullmatch(raw):
            return raw
        digits = sum(1 for ch in raw if ch.isdigit())
        min_digits = 7 if raw.startswith("+") else 9
        if min_digits <= digits <= 15:
            return "[REDACTED:PHONE]"
        return raw

    value = _PHONE_RE.sub(_phone_sub, value)
    value = _HONORIFIC_NAME_RE.sub("[REDACTED:PERSON]", value)

    def _initial_sub(match: re.Match[str]) -> str:
        surname = match.group(2)
        if surname.lower() in _INITIAL_SURNAME_STOPWORDS:
            return match.group(0)
        prefix = value[:match.start()]
        prev_match = re.search(r"([A-Za-z]+)\s*$", prefix)
        if prev_match and prev_match.group(1).lower() in _INITIAL_PRECEDING_LABELS:
            return match.group(0)
        return "[REDACTED:PERSON]"

    value = _INITIAL_NAME_RE.sub(_initial_sub, value)
    token_candidates: list[str] = []
    for name in person_names:
        if name and len(name) >= 3:
            words = name.strip().split()
            if len(words) > 1:
                expr = r"[\s\u00a0._-]+".join(map(re.escape, words)) + _PERSON_SUFFIX_RE
            else:
                expr = re.escape(name.strip()) + _PERSON_SUFFIX_RE
            value = re.sub(
                r"(?i)(?<!\w)" + expr + r"(?!\w)",
                "[REDACTED:PERSON]",
                value,
            )
            token_candidates.extend(_eligible_person_tokens(name))
    for tok in sorted(set(token_candidates), key=len, reverse=True):
        value = re.sub(
            r"(?i)(?<!\w)" + re.escape(tok) + _PERSON_SUFFIX_RE + r"(?!\w)",
            "[REDACTED:PERSON]",
            value,
        )
    if "[REDACTED:" in value:
        value = _REDACTED_DEFANGED_DOMAIN_RE.sub("[REDACTED:DOMAIN]", value)
    return value


class ExportRedaction:
    """Share opaque references, blinded digests, and private literals across one delivery."""

    def __init__(self) -> None:
        self._salt = secrets.token_hex(16)
        self._ids: dict[str, str] = {}
        self._used: set[str] = set()
        self._digests: dict[tuple[int, str], str] = {}
        self._terms: dict[str, str] = {}
        self._person_patterns: list[str] = []
        self._person_pattern_set: set[str] = set()
        self._person_tokens: set[str] = set()
        self._matches: re.Pattern | None = None
        self._filenames: dict[str, str] = {}

    def _alloc_opaque_id(self, original: str, prefix: str, sep: str) -> str:
        while True:
            token = f"{prefix}{sep}{secrets.token_hex(8)}"
            if token != original and token not in self._used and token not in self._ids:
                self._used.add(token)
                return token

    def entity_id(self, original: str, kind: str = "") -> str:
        if not original:
            return original
        if original not in self._ids:
            kind = kind or original.partition(":")[0]
            token = self._alloc_opaque_id(original, kind, ":")
            self._ids[original] = token
            if not _ID.fullmatch(original) and len(original) >= 4:
                self._terms[original.casefold()] = token
                self._matches = None
        return self._ids[original]

    def record_id(self, original: str, prefix: str = "") -> str:
        if not original:
            return original
        if original not in self._ids:
            pfx = (prefix or original.partition("_")[0] or "id").strip().lower()
            token = self._alloc_opaque_id(original, pfx, "_")
            self._ids[original] = token
            if not _RECORD_ID.fullmatch(original) and len(original) >= 4:
                self._terms[original.casefold()] = token
                self._matches = None
        return self._ids[original]

    def remember_digest(self, raw: Any, *, length: int = 0, tag: str = "digest") -> str:
        """Return a per-export blinded hex digest unlinkable across deliveries."""
        _ = tag
        text = str(raw or "").strip()
        if not text or not _HEX_DIGEST_RE.fullmatch(text):
            return text
        low = text.lower()
        out_len = length or len(low)
        cache_key = (out_len, low)
        if cache_key not in self._digests:
            blinded = hashlib.sha256(
                f"{self._salt}:{out_len}:{low}".encode("utf-8")
            ).hexdigest()[:out_len]
            if blinded == low:
                blinded = hashlib.sha256(
                    f"{self._salt}:{out_len}:{low}:1".encode("utf-8")
                ).hexdigest()[:out_len]
            self._digests[cache_key] = blinded
            self._ids[text] = blinded
            self._ids[low] = blinded
            self._terms[low] = blinded
            if len(low) == 64 and out_len == 64:
                self._terms.setdefault(low[:20], blinded[:20])
                self._terms.setdefault(low[:16], blinded[:16])
            self._matches = None
        return self._digests[cache_key]

    def _add_person_pattern(self, expr: str) -> None:
        if expr not in self._person_pattern_set:
            self._person_pattern_set.add(expr)
            self._person_patterns.append(expr)
            self._matches = None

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
                first, last = words[0], words[-1]
                terms.update(("".join(words), first[0] + last, f"{last}, {first}"))
                self._add_person_pattern(
                    re.escape(first[0])
                    + r"(?:\.[\s\u00a0._-]*|[\s\u00a0._-]+)"
                    + re.escape(last)
                    + _PERSON_SUFFIX_RE
                )
                self._add_person_pattern(
                    re.escape(last) + r",\s*" + re.escape(first[0]) + r"\.?"
                )
                if len(last) >= 3:
                    self._add_person_pattern(
                        r"(?:mr|mrs|ms|mx|miss|dr|prof|sir|madam|rev)\.?[\s\u00a0]+"
                        + re.escape(last)
                        + _PERSON_SUFFIX_RE
                    )
                self._add_person_pattern(
                    r"(?:mr|mrs|ms|mx|miss|dr|prof|sir|madam|rev)\.?[\s\u00a0]+"
                    + r"[\s\u00a0._-]+".join(map(re.escape, words))
                    + _PERSON_SUFFIX_RE
                )
            for token in _eligible_person_tokens(text):
                if token not in self._person_tokens:
                    self._person_tokens.add(token)
                    self._matches = None
        elif label == "LOCATION":
            terms.add(text.split(",")[0])
            if "(" in text:
                terms.add(text.split("(")[-1].rstrip(")").split(",")[0])
        elif label == "HANDLE":
            stripped = text.lstrip("@")
            terms.add(stripped)
            compact = re.sub(r"[-_.]", "", stripped)
            if len(compact) >= 5:
                terms.add(compact)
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
        elif kind == "hash":
            for key in ("value", "canonical_value", "display_value"):
                self.remember_digest(data.get(key), tag="sha256")
        for key, val in data.items():
            key_l = str(key).lower()
            if key_l in LOCATION_KEYS:
                self.remember(val, "LOCATION")
            elif key_l in HANDLE_KEYS:
                self.remember(val, "HANDLE")
            elif key_l in EXIF_IDENTITY_KEYS:
                self.remember(val, "METADATA")
            elif key_l in DIGEST_KEYS:
                if isinstance(val, str):
                    self.remember_digest(val, tag=key_l)
                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            self.remember_digest(item, tag=key_l)
            if isinstance(val, (dict, list)):
                self.learn(val)
        attr = str(data.get("predicate", "")).lower().removeprefix("has_attribute:")
        if attr in LOCATION_KEYS | HANDLE_KEYS | EXIF_IDENTITY_KEYS | DIGEST_KEYS:
            obj = data.get("object")
            if isinstance(obj, dict):
                lit = obj.get("literal")
                if attr in LOCATION_KEYS:
                    self.remember(lit, "LOCATION")
                elif attr in HANDLE_KEYS:
                    self.remember(lit, "HANDLE")
                elif attr in EXIF_IDENTITY_KEYS:
                    self.remember(lit, "METADATA")
                elif attr in DIGEST_KEYS:
                    self.remember_digest(lit, tag=attr)

    def text(self, value: Any) -> str:
        text = str(value) if value is not None else ""
        if text in self._ids:
            return self._ids[text]
        low = text.lower()
        if _HEX_DIGEST_RE.fullmatch(text) and low in self._ids:
            return self._ids[low]
        if _ID.fullmatch(text):
            return self.entity_id(text)
        if _RECORD_ID.fullmatch(text):
            return self.record_id(text, text.partition("_")[0])
        text = _ID.sub(lambda m: self.entity_id(m[0]), text)
        text = _RECORD_ID.sub(lambda m: self.record_id(m[0], m[1]), text)
        text = redact_pii_text(scrub_proxy_credentials(text))
        if not self._terms and not self._person_patterns and not self._person_tokens:
            return text
        if self._matches is None:
            # Order longest/compound patterns first, then exact terms, then standalone PERSON tokens.
            expressions = list(sorted(self._person_patterns, key=len, reverse=True))
            for term in sorted(self._terms, key=len, reverse=True):
                if self._terms[term] == "[REDACTED:PERSON]" and " " in term:
                    expressions.append(
                        r"[\s\u00a0._-]+".join(map(re.escape, term.split())) + _PERSON_SUFFIX_RE
                    )
                else:
                    expressions.append(re.escape(term))
            for token in sorted(self._person_tokens, key=len, reverse=True):
                expressions.append(re.escape(token) + _PERSON_SUFFIX_RE)
            self._matches = re.compile(r"(?<![^\W_])(?:" + "|".join(expressions) + r")(?![^\W_])", re.I)

        scrubbed = self._matches.sub(lambda m: self._terms.get(m[0].casefold(), "[REDACTED:PERSON]"), text)
        if "[REDACTED:" in scrubbed:
            scrubbed = _REDACTED_DEFANGED_DOMAIN_RE.sub("[REDACTED:DOMAIN]", scrubbed)
        return scrubbed

    def value(self, value: Any, key: str = "") -> Any:
        low_key = key.lower()
        if value and low_key in LOCATION_KEYS:
            return "[REDACTED:LOCATION]"
        if value and low_key in HANDLE_KEYS:
            return "[REDACTED:HANDLE]"
        if value and low_key in EXIF_IDENTITY_KEYS:
            return "[REDACTED:METADATA]"
        if value and low_key in PATH_KEYS:
            return "[REDACTED:LOCAL_PATH]"
        if value and low_key in DIGEST_KEYS:
            if isinstance(value, str):
                return self.remember_digest(value, tag=low_key)
            if isinstance(value, list):
                return [
                    self.remember_digest(item, tag=low_key)
                    if isinstance(item, str)
                    else self.value(item)
                    for item in value
                ]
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
