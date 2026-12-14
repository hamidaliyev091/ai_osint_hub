"""Python-native passive TLS certificate collector — SSRF-guarded."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import socket
import ssl
from typing import Any

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import assert_safe_host
from hub.tools.builtin import BuiltinOutput

__all__ = ["collect"]

DEFAULT_TIMEOUT_SEC = 15


def _extract_host(target: str) -> str:
    """Reduce a URL or ``host[:port]`` target to a bare hostname."""
    text = str(target or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end].lower() if end > 0 else ""
    if text.count(":") == 1:
        head, _, tail = text.rpartition(":")
        if tail.isdigit():
            text = head
    return text.strip().strip("[]").strip().lower().rstrip(".")


def _rdn_to_dict(rdn: Any) -> dict[str, str]:
    """Flatten getpeercert()'s nested RDN structure into a plain dict."""
    result: dict[str, str] = {}
    if not rdn:
        return result
    for entry in rdn:
        try:
            pairs = entry if isinstance(entry, (list, tuple)) else [entry]
        except TypeError:
            continue
        for pair in pairs:
            try:
                key, value = pair
            except (TypeError, ValueError):
                continue
            result[str(key)] = str(value)
    return result


def _x509_name_to_dict(name: Any) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for attr in name:
        oid_name = getattr(getattr(attr, "oid", None), "_name", "") or str(
            getattr(attr, "oid", "")
        )
        mapping[oid_name] = str(attr.value)
    return mapping


def _normalize_key_type(public_key: Any) -> str:
    name = type(public_key).__name__
    for prefix, label in (
        ("RSAPublicKey", "RSA"),
        ("EllipticCurvePublicKey", "EC"),
        ("Ed25519PublicKey", "Ed25519"),
        ("Ed448PublicKey", "Ed448"),
        ("DSAPublicKey", "DSA"),
    ):
        if prefix in name or name.startswith("_") and prefix.lower() in name.lower():
            return label
    return name.lstrip("_")


def _extract_x509_metadata(der_bytes: bytes | None) -> dict[str, Any]:
    """Extract key bits, signature algorithm, SHA-256 fingerprint, and expiry from DER bytes."""
    if not der_bytes:
        return {}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_der_x509_certificate(der_bytes)
        pub = cert.public_key()
        key_bits = getattr(pub, "key_size", None)
        sig_oid = cert.signature_algorithm_oid
        sig_alg = getattr(sig_oid, "_name", "") or getattr(sig_oid, "dotted_string", "")
        na = getattr(cert, "not_valid_after_utc", None)
        if na is None:
            na = cert.not_valid_after.replace(tzinfo=timezone.utc)
        out: dict[str, Any] = {
            "key_type": _normalize_key_type(pub),
            "sig_algorithm": str(sig_alg),
            "fingerprints": {"sha256": cert.fingerprint(hashes.SHA256()).hex()},
            "expired": na < datetime.now(timezone.utc),
        }
        if isinstance(key_bits, int) and key_bits > 0:
            out["key_bits"] = key_bits
        return out
    except Exception:  # noqa: BLE001 - mock/broken DER payloads fail cleanly
        return {}


def _decode_der_cert(der_bytes: bytes) -> dict[str, Any]:
    """Decode binary DER certificate without OpenSSL trust validation."""
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der_bytes)
        sans: list[list[str]] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            for dns_name in ext.get_values_for_type(x509.DNSName):
                sans.append(["DNS", str(dns_name)])
            for ip_addr in ext.get_values_for_type(x509.IPAddress):
                sans.append(["IP Address", str(ip_addr)])
        except x509.ExtensionNotFound:
            pass
        nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        meta = _extract_x509_metadata(der_bytes)
        return {
            "subject": _x509_name_to_dict(cert.subject),
            "issuer": _x509_name_to_dict(cert.issuer),
            "subjectAltName": sans,
            "notBefore": str(nb),
            "notAfter": str(na),
            **meta,
        }
    except Exception:  # noqa: BLE001 - stdlib temp PEM decode fallback
        import os
        import tempfile

        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        fd, tmp_path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(pem)
            decoded = ssl._ssl._test_decode_cert(tmp_path) or {}  # type: ignore[attr-defined]
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return {
            "subject": _rdn_to_dict(decoded.get("subject")),
            "issuer": _rdn_to_dict(decoded.get("issuer")),
            "subjectAltName": [
                [str(kind), str(val)] for kind, val in decoded.get("subjectAltName", [])
            ],
            "notBefore": str(decoded.get("notBefore", "")),
            "notAfter": str(decoded.get("notAfter", "")),
        }


def _peer_cert_payload(host: str, timeout_sec: int) -> dict[str, Any]:
    """Blocking TLS handshake + peer-certificate extraction (with unverified leaf fallback)."""
    context = ssl.create_default_context()
    # Validate the chain (rejects broken MITM) but not the hostname: OSINT
    # collection must work for hosts whose certificate name does not match.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        with socket.create_connection((host, 443), timeout=timeout_sec) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert() or {}
                der_bytes = tls_socket.getpeercert(binary_form=True)
                version = tls_socket.version() or ""
        x509_meta = _extract_x509_metadata(der_bytes)
        return {
            "host": host,
            "version": str(version),
            "verified": True,
            "subject": _rdn_to_dict(certificate.get("subject")),
            "issuer": _rdn_to_dict(certificate.get("issuer")),
            "subjectAltName": [[str(kind), str(value)]
                               for kind, value in certificate.get("subjectAltName", [])],
            "notBefore": str(certificate.get("notBefore", "")),
            "notAfter": str(certificate.get("notAfter", "")),
            **x509_meta,
        }
    except ssl.SSLCertVerificationError as verify_exc:
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=timeout_sec) as raw_socket:
            with unverified.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                der_bytes = tls_socket.getpeercert(binary_form=True)
                version = tls_socket.version() or ""
        if not der_bytes:
            raise
        decoded = _decode_der_cert(der_bytes)
        return {
            "host": host,
            "version": str(version),
            "verified": False,
            "verification_error": str(verify_exc),
            **decoded,
        }


async def _collect_host(host: str, timeout_sec: int) -> BuiltinOutput:
    safe, reason = await asyncio.to_thread(assert_safe_host, host)
    if not safe:
        return BuiltinOutput(exit_code=-1, stderr=reason, error_code=ErrorCode.SCOPE_BLOCKED,
                             error_message=reason)
    try:
        payload = await asyncio.to_thread(_peer_cert_payload, host, timeout_sec)
    except (asyncio.TimeoutError, TimeoutError) as exc:
        message = f"TLS handshake timed out after {timeout_sec}s for {host}: {exc}"
        return BuiltinOutput(exit_code=-1, stderr=str(exc), error_code=ErrorCode.TIMEOUT,
                             error_message=message)
    except ssl.SSLError as exc:
        message = f"TLS handshake failed for {host}: {exc}"
        return BuiltinOutput(exit_code=1, stderr=str(exc), error_message=message)
    except socket.gaierror as exc:
        message = f"DNS resolution failed for {host}: {exc}"
        return BuiltinOutput(exit_code=1, stderr=str(exc), error_message=message)
    except OSError as exc:
        message = f"TLS connection failed for {host}: {exc}"
        return BuiltinOutput(exit_code=1, stderr=str(exc), error_message=message)
    except Exception as exc:  # noqa: BLE001 - a collector must never raise
        message = f"TLS certificate collection error for {host}: {type(exc).__name__}: {exc}"
        return BuiltinOutput(exit_code=1, stderr=str(exc), error_message=message)

    if not payload["subject"] and not payload["issuer"] and not payload["subjectAltName"]:
        message = f"no peer certificate returned by {host}"
        return BuiltinOutput(exit_code=1, stderr=message, error_message=message)
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)


async def collect(params: dict, *, timeout_sec: int, scope: ScopeConfig) -> BuiltinOutput:
    """Read the peer TLS certificate of ``https://<target>:443``."""
    _ = scope  # host allow/deny lists are enforced by the runtime policy gate
    target = str((params or {}).get("target") or "").strip()
    if not target:
        return BuiltinOutput(
            exit_code=2,
            stderr="missing required parameter: target",
            error_message="tls_cert requires a non-empty 'target'",
        )
    host = _extract_host(target)
    if not host:
        return BuiltinOutput(exit_code=2, stderr=f"invalid target host: {target!r}",
                             error_message=f"tls_cert received an invalid target: {target!r}")
    try:
        return await asyncio.wait_for(_collect_host(host, timeout_sec), timeout=timeout_sec)
    except (asyncio.TimeoutError, TimeoutError):
        message = f"TLS certificate collection timed out after {timeout_sec}s for {host}"
        return BuiltinOutput(exit_code=-1, stderr=message, error_code=ErrorCode.TIMEOUT,
                             error_message=message)
