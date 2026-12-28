"""Shared syntax checks before transport-specific DNS and address policy."""

import ipaddress
import re
from urllib.parse import SplitResult, urlsplit

_HTTP_SCHEMES = frozenset({"http", "https"})
ALLOWED_PROXY_SCHEMES = _HTTP_SCHEMES | {"socks5", "socks5h"}
_IPV4_SHORTHAND_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$")


def is_noncanonical_ipv4(host: str) -> bool:
    """True for decimal/hex/octal/shorthand IPv4 literals (e.g. ``127.1``, ``2130706433``, ``0x7f.1``)."""
    norm = str(host or "").strip().lower().rstrip(".").strip("[]")
    if not norm or ":" in norm:
        return False
    try:
        ipaddress.IPv4Address(norm)
        return False
    except ValueError:
        pass
    labels = norm.split(".")
    if not labels or any(not lbl for lbl in labels):
        return False
    if len(labels) <= 4 and all(_IPV4_SHORTHAND_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return True
    return labels[-1].isdigit()


def validated_endpoint(url: str, *, proxy: bool = False) -> SplitResult:
    """Force lazy port/authority validation without echoing untrusted URL text."""
    try:
        parts = urlsplit(url)
        allowed = ALLOWED_PROXY_SCHEMES if proxy else _HTTP_SCHEMES
        if (
            parts.scheme in allowed and parts.hostname and parts.hostname.rstrip(".")
            and not is_noncanonical_ipv4(parts.hostname)
            and not parts.netloc.endswith(":") and parts.port != 0
            and (proxy or parts.username is None)
            and "\\" not in parts.netloc and not any(c.isspace() for c in parts.netloc)
            and not any(c in url for c in "\r\n\t\0")
        ):
            return parts
    except ValueError:
        pass
    raise ValueError("Invalid proxy URL" if proxy else "Invalid HTTP URL")
