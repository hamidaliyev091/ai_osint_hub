"""AES-256-GCM envelope encryption for local secret vaults (credentials & AI config).

Key resolution order:
  1. ``AI_OSINT_HUB_VAULT_KEY`` environment variable (64-char hex or base64 encoding 32 bytes).
  2. ``<home_dir>/vault.key`` (32 random bytes, base64-encoded, created atomically with 0600 on POSIX).

Legacy plaintext v1 JSON vaults continue to load cleanly unless
``AI_OSINT_HUB_REQUIRE_ENCRYPTED_VAULT=1`` is set, and are automatically upgraded to
encrypted v2 envelopes on the next write. Tampered ciphertext or invalid keys fail closed.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hub.ingest.json_stream import check_json_depth
from hub.security.file_lock import atomic_write, file_lock

VAULT_ENVELOPE_VERSION = 2
VAULT_ENC_ALG = "aes-256-gcm"
VAULT_KEY_ENV = "AI_OSINT_HUB_VAULT_KEY"
REQUIRE_ENCRYPTED_ENV = "AI_OSINT_HUB_REQUIRE_ENCRYPTED_VAULT"
VAULT_KEY_FILENAME = "vault.key"
_BOOL_TRUE = frozenset({"1", "true", "yes", "on"})


class VaultError(ValueError):
    """Raised when vault key loading, encryption, or decryption fails closed."""


def _aad_for(purpose: str) -> bytes:
    clean = str(purpose or "vault").strip().lower() or "vault"
    return f"ai-osint-hub:{clean}:v2".encode("utf-8")


def _require_encrypted_default() -> bool:
    return os.environ.get(REQUIRE_ENCRYPTED_ENV, "").strip().lower() in _BOOL_TRUE


def _decode_key_material(raw: str) -> bytes:
    text = str(raw or "").strip()
    if not text:
        raise VaultError("empty vault key material")
    if len(text) == 64:
        try:
            key = bytes.fromhex(text)
            if len(key) == 32:
                return key
        except ValueError:
            pass
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = text if decoder is base64.b64decode else text + ("=" * (-len(text) % 4))
            key = decoder(padded.encode("ascii")) if decoder is base64.urlsafe_b64decode else decoder(text, validate=True)
            if len(key) == 32:
                return key
        except (ValueError, binascii.Error, UnicodeEncodeError):
            continue
    raise VaultError("vault key must decode to exactly 32 bytes (64 hex chars or base64)")


def _atomic_write_text(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, text.encode("utf-8"))
    except OSError:
        raise VaultError("Unable to write private vault file") from None


def _resolve_home_dir(path: Path | None = None, home_dir: Path | str | None = None) -> Path:
    if home_dir is not None:
        return Path(home_dir).expanduser().resolve()
    if path is not None:
        return path.expanduser().resolve().parent
    env_home = os.environ.get("AI_OSINT_HUB_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".ai_osint_hub").resolve()


def load_or_create_key(
    home_dir: Path | str | None = None,
    *,
    create: bool = True,
) -> bytes:
    """Resolve the 32-byte AES-256-GCM key from env or ``<home_dir>/vault.key``."""
    env_key = os.environ.get(VAULT_KEY_ENV, "").strip()
    if env_key:
        return _decode_key_material(env_key)

    try:
        key_path = _resolve_home_dir(home_dir=home_dir) / VAULT_KEY_FILENAME
        try:
            return _decode_key_material(key_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            if not create or key_path.is_symlink():
                raise VaultError("Vault key not found") from None

        key_path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(key_path):
            try:
                return _decode_key_material(key_path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                key = os.urandom(32)
                _atomic_write_text(key_path, base64.b64encode(key).decode("ascii") + "\n")
                return key
    except (OSError, UnicodeError):
        raise VaultError("Unable to access vault key") from None


def is_encrypted_envelope(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get("enc") == VAULT_ENC_ALG
        and "ciphertext" in payload
        and "nonce" in payload
    )


def encrypt_dict(
    payload: dict[str, Any],
    *,
    purpose: str,
    home_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Encrypt a JSON dict into a v2 AES-256-GCM envelope."""
    key = load_or_create_key(home_dir=home_dir, create=True)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad_for(purpose))
    return {
        "version": VAULT_ENVELOPE_VERSION,
        "enc": VAULT_ENC_ALG,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_dict(
    envelope: dict[str, Any],
    *,
    purpose: str,
    home_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Decrypt a v2 AES-256-GCM envelope; raises ``VaultError`` on tamper/mismatch."""
    if (
        not is_encrypted_envelope(envelope)
        or type(envelope.get("version")) is not int
        or envelope.get("version") != VAULT_ENVELOPE_VERSION
        or not isinstance(envelope["nonce"], str)
        or not isinstance(envelope["ciphertext"], str)
    ):
        raise VaultError("unsupported vault envelope format")
    try:
        nonce = base64.b64decode(str(envelope.get("nonce") or ""), validate=True)
        ciphertext = base64.b64decode(str(envelope.get("ciphertext") or ""), validate=True)
    except (ValueError, binascii.Error):
        raise VaultError("corrupt vault envelope encoding") from None
    if len(nonce) != 12 or not ciphertext:
        raise VaultError("invalid AES-GCM nonce or empty ciphertext")

    key = load_or_create_key(home_dir=home_dir, create=False)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _aad_for(purpose))
    except InvalidTag as exc:
        raise VaultError("vault decryption failed (tampered payload or wrong key)") from exc
    try:
        check_json_depth(plaintext)
        decoded = json.loads(plaintext.decode("utf-8"))
    except (ValueError, RecursionError):
        raise VaultError("decrypted vault payload is not valid JSON") from None
    if not isinstance(decoded, dict):
        raise VaultError("decrypted vault payload must be a JSON object")
    return decoded


def write_encrypted_json(
    path: Path,
    payload: dict[str, Any],
    *,
    purpose: str,
    home_dir: Path | str | None = None,
) -> None:
    """Encrypt ``payload`` and write it atomically to ``path``."""
    resolved_home = _resolve_home_dir(path=path, home_dir=home_dir)
    envelope = encrypt_dict(payload, purpose=purpose, home_dir=resolved_home)
    _atomic_write_text(path, json.dumps(envelope, indent=2, sort_keys=True) + "\n")


def read_encrypted_json(
    path: Path,
    *,
    purpose: str,
    home_dir: Path | str | None = None,
    require_encrypted: bool | None = None,
) -> dict[str, Any]:
    """Read an encrypted v2 envelope or legacy v1 plaintext JSON file."""
    strict = _require_encrypted_default() if require_encrypted is None else bool(require_encrypted)
    try:
        raw_text = path.read_text(encoding="utf-8")
        check_json_depth(raw_text)
        parsed = json.loads(raw_text)
    except FileNotFoundError:
        if path.is_symlink():
            raise VaultError("Unable to read vault file") from None
        return {}
    except OSError:
        raise VaultError("Unable to read vault file") from None
    except (ValueError, RecursionError):
        raise VaultError("Invalid vault JSON") from None
    if not isinstance(parsed, dict):
        raise VaultError("Vault file must contain a JSON object")
    if {"enc", "nonce", "ciphertext"} & parsed.keys() or parsed.get("version", 1) != 1:
        resolved_home = _resolve_home_dir(path=path, home_dir=home_dir)
        return decrypt_dict(parsed, purpose=purpose, home_dir=resolved_home)
    if strict:
        raise VaultError(f"plaintext vault rejected ({REQUIRE_ENCRYPTED_ENV}=1)")
    return parsed


__all__ = [
    "VAULT_ENVELOPE_VERSION",
    "VAULT_ENC_ALG",
    "VAULT_KEY_ENV",
    "REQUIRE_ENCRYPTED_ENV",
    "VAULT_KEY_FILENAME",
    "VaultError",
    "load_or_create_key",
    "is_encrypted_envelope",
    "encrypt_dict",
    "decrypt_dict",
    "write_encrypted_json",
    "read_encrypted_json",
]
