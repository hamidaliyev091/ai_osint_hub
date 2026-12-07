"""Pure deterministic entity extractors shared across intake and tool parsers.

Zero hardcoded personal/regional assumptions; extracts emails, URLs, domains,
social profile username hints, and plausible phone strings from arbitrary text.
"""

from __future__ import annotations

import re

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r'https?://[^\s<>"]+')
_PHONE_CANDIDATE_RE = re.compile(r"(?<![\w])\+?\d[\d\s().-]{6,}\d(?![\w])")

_SOCIAL_URL_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"github\.com/([a-zA-Z0-9_-]+)", "github"),
    (r"(?:twitter|x)\.com/([a-zA-Z0-9_]+)", "twitter"),
    (r"reddit\.com/u(?:ser)?/([a-zA-Z0-9_-]+)", "reddit"),
    (r"linkedin\.com/in/([a-zA-Z0-9_-]+)", "linkedin"),
    (r"instagram\.com/([a-zA-Z0-9_.]+)", "instagram"),
    (r"facebook\.com/([a-zA-Z0-9.]+)", "facebook"),
    (r"youtube\.com/@?([a-zA-Z0-9_-]+)", "youtube"),
    (r"tiktok\.com/@([a-zA-Z0-9_.]+)", "tiktok"),
    (r"chess\.com/member/([a-zA-Z0-9_-]+)", "chess"),
    (r"spotify\.com/user/([a-zA-Z0-9_-]+)", "spotify"),
)


def extract_emails(text: str) -> list[str]:
    """Extract email addresses from arbitrary text."""
    return list(set(_EMAIL_RE.findall(text or "")))


def extract_domains(text: str) -> list[str]:
    """Extract domain names from arbitrary text."""
    return list(
        set(
            d
            for d in _DOMAIN_RE.findall(text or "")
            if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", d)
            and not d.startswith(("http://", "https://"))
        )
    )


def extract_urls(text: str) -> list[str]:
    """Extract URLs from arbitrary text."""
    return list(set(_URL_RE.findall(text or "")))


def extract_usernames_from_urls(urls: list[str]) -> list[dict]:
    """Extract username hints from social media URLs."""
    results = []
    for url in urls or ():
        for pattern, platform in _SOCIAL_URL_PATTERNS:
            match = re.search(pattern, url, re.IGNORECASE)
            if match:
                results.append({"platform": platform, "username": match.group(1).lower()})
    return results


def extract_phones(text: str) -> list[str]:
    """Extract plausible phone numbers (E.164-ish) from arbitrary text.

    Requires either an explicit ``+`` prefix with 8-15 digits or a bare number
    with 10-15 digits, which avoids matching years, IDs and timestamps.
    """
    results: set[str] = set()
    for match in _PHONE_CANDIDATE_RE.finditer(text or ""):
        raw = match.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        has_plus = raw.startswith("+")
        if not (
            (has_plus and 8 <= len(digits) <= 15)
            or (not has_plus and 10 <= len(digits) <= 15)
        ):
            continue
        if (
            re.fullmatch(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}", raw)
            or re.fullmatch(r"\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}", raw)
            or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw)
        ):
            continue
        results.add(("+" if has_plus else "") + digits)
    return sorted(results)


__all__ = [
    "extract_emails",
    "extract_domains",
    "extract_urls",
    "extract_usernames_from_urls",
    "extract_phones",
]
