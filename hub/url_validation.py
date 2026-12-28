"""Shared syntax checks before transport-specific DNS and address policy."""

from urllib.parse import SplitResult, urlsplit

_HTTP_SCHEMES = frozenset({"http", "https"})
ALLOWED_PROXY_SCHEMES = _HTTP_SCHEMES | {"socks5", "socks5h"}


def validated_endpoint(url: str, *, proxy: bool = False) -> SplitResult:
    """Force lazy port/authority validation without echoing untrusted URL text."""
    try:
        parts = urlsplit(url)
        allowed = ALLOWED_PROXY_SCHEMES if proxy else _HTTP_SCHEMES
        if (
            parts.scheme in allowed and parts.hostname and parts.hostname.rstrip(".")
            and not parts.netloc.endswith(":") and parts.port != 0
            and (proxy or parts.username is None)
            and "\\" not in parts.netloc and not any(c.isspace() for c in parts.netloc)
            and not any(c in url for c in "\r\n\t\0")
        ):
            return parts
    except ValueError:
        pass
    raise ValueError("Invalid proxy URL" if proxy else "Invalid HTTP URL")
