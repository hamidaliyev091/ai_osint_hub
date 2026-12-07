"""Open-source Ed25519 signing and SHA-256 hash-chain primitives (Stage 2 ProofPack)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS_HASH = "0" * 64


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` deterministically as UTF-8 compact sorted JSON."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _raw_public_bytes(pub_key: Ed25519PublicKey) -> bytes:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def key_fingerprint(public_key_source: bytes | str | Path | Ed25519PublicKey) -> str:
    """Return ``ed25519:<16-hex>`` key identifier for a public key."""
    pub_key, _b64, _fid = parse_public_key(public_key_source)
    digest = hashlib.sha256(_raw_public_bytes(pub_key)).hexdigest()[:16]
    return f"ed25519:{digest}"


def generate_keypair() -> tuple[bytes, str, str]:
    """Generate a new Ed25519 keypair: ``(private_pem_bytes, public_key_b64, key_id)``."""
    priv = Ed25519PrivateKey.generate()
    private_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = _raw_public_bytes(priv.public_key())
    public_b64 = base64.b64encode(raw_pub).decode("ascii")
    key_id = f"ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}"
    return private_pem, public_b64, key_id


def _looks_like_file_path(value: str) -> Path | None:
    text = value.strip()
    if not text or "-----BEGIN" in text or "\n" in text or "\r" in text or len(text) > 512:
        return None
    try:
        candidate = Path(text).expanduser()
        if candidate.is_file():
            return candidate
    except OSError:
        return None
    return None


def load_private_key(
    source: bytes | str | Path | Ed25519PrivateKey,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS8 PEM bytes/text or a file path."""
    if isinstance(source, Ed25519PrivateKey):
        return source
    if isinstance(source, Path):
        data = source.expanduser().read_bytes()
    elif isinstance(source, bytes):
        data = source
    elif isinstance(source, str):
        path = _looks_like_file_path(source)
        data = path.read_bytes() if path is not None else source.strip().encode("utf-8")
    else:
        raise ValueError(f"unsupported private key type: {type(source).__name__}")

    if b"-----BEGIN" in data:
        loaded = serialization.load_pem_private_key(data, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("private key must be Ed25519")
        return loaded

    text = data.decode("ascii", errors="strict").strip()
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"invalid Ed25519 private key material: {exc}") from exc
    if len(raw) != 32:
        raise ValueError("raw Ed25519 private key must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_b64_from_private(
    private_key: bytes | str | Path | Ed25519PrivateKey,
) -> str:
    """Derive standard base64 32-byte public key from an Ed25519 private key."""
    priv = load_private_key(private_key)
    return base64.b64encode(_raw_public_bytes(priv.public_key())).decode("ascii")


def parse_public_key(
    source: bytes | str | Path | Ed25519PublicKey,
) -> tuple[Ed25519PublicKey, str, str]:
    """Parse an Ed25519 public key (raw b64, PEM, or file) -> ``(key, b64, key_id)``."""
    if isinstance(source, Ed25519PublicKey):
        raw_pub = _raw_public_bytes(source)
        b64 = base64.b64encode(raw_pub).decode("ascii")
        return source, b64, f"ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}"

    if isinstance(source, Path):
        data = source.expanduser().read_bytes()
    elif isinstance(source, bytes):
        data = source
    elif isinstance(source, str):
        path = _looks_like_file_path(source)
        data = path.read_bytes() if path is not None else source.strip().encode("utf-8")
    else:
        raise ValueError(f"unsupported public key type: {type(source).__name__}")

    if b"-----BEGIN" in data:
        loaded = serialization.load_pem_public_key(data)
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("public key must be Ed25519")
        raw_pub = _raw_public_bytes(loaded)
        b64 = base64.b64encode(raw_pub).decode("ascii")
        return loaded, b64, f"ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}"

    text = data.decode("ascii", errors="strict").strip()
    try:
        raw_pub = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"invalid base64 public key: {exc}") from exc
    if len(raw_pub) != 32:
        raise ValueError("raw Ed25519 public key must be 32 bytes")
    pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
    b64 = base64.b64encode(raw_pub).decode("ascii")
    return pub_key, b64, f"ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}"


def sign_bytes(
    data: bytes,
    private_key_source: bytes | str | Path | Ed25519PrivateKey,
) -> str:
    """Sign ``data`` with an Ed25519 private key and return base64 signature."""
    priv = load_private_key(private_key_source)
    sig = priv.sign(bytes(data))
    return base64.b64encode(sig).decode("ascii")


def verify_bytes(
    data: bytes,
    signature_b64: str,
    public_key_source: bytes | str | Path | Ed25519PublicKey,
) -> bool:
    """Verify a base64 Ed25519 signature over ``data``; fails closed to ``False``."""
    try:
        sig = base64.b64decode(str(signature_b64 or "").strip(), validate=True)
        if len(sig) != 64:
            return False
        pub_key, _b64, _kid = parse_public_key(public_key_source)
        pub_key.verify(sig, bytes(data))
        return True
    except (ValueError, binascii.Error, InvalidSignature, OSError, UnicodeDecodeError):
        return False


def chain_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash-chain link ``H(prev_hash + '\\n' + canonical_json(payload))``."""
    material = (str(prev_hash or GENESIS_HASH) + "\n").encode("utf-8") + canonical_json_bytes(payload)
    return hashlib.sha256(material).hexdigest()


def write_private_key_file(path: str | Path, private_pem: bytes) -> Path:
    """Atomically write an Ed25519 private key PEM file with restrictive permissions."""
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    tmp.write_bytes(private_pem)
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    os.replace(tmp, target)
    try:
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return target


__all__ = [
    "GENESIS_HASH",
    "canonical_json_bytes",
    "key_fingerprint",
    "generate_keypair",
    "load_private_key",
    "public_key_b64_from_private",
    "parse_public_key",
    "sign_bytes",
    "verify_bytes",
    "chain_hash",
    "write_private_key_file",
]
