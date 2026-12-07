"""Security layer: code-enforced scope policy + prompt-injection quarantine.

Both modules are deterministic. ``policy`` decides whether a capability may run
at all (and which hosts network collectors may touch); ``quarantine`` renders
attacker-controlled output safe before it ever reaches an LLM prompt.
"""

from hub.security.policy import (
    PolicyDecision,
    assert_safe_host,
    check_capability,
    extract_targets,
    host_in_scope,
    is_public_ip,
)
from hub.security.quarantine import (
    SECURITY_SYSTEM_PROMPT,
    detect_injection,
    sanitize_struct,
    sanitize_untrusted,
    wrap_untrusted,
)
from hub.security.roe import (
    ROE_TRUSTED_PUBKEY_ENV,
    RoEVerificationResult,
    env_trusted_pubkeys,
    is_within_roe_window,
    load_roe_file,
    save_roe_file,
    sign_roe,
    verify_roe,
)
from hub.security.signing import (
    GENESIS_HASH,
    chain_hash,
    generate_keypair,
    sign_bytes,
    verify_bytes,
)
from hub.security.vault import (
    VaultError,
    read_encrypted_json,
    write_encrypted_json,
)

__all__ = [
    "PolicyDecision",
    "assert_safe_host",
    "check_capability",
    "extract_targets",
    "host_in_scope",
    "is_public_ip",
    "SECURITY_SYSTEM_PROMPT",
    "detect_injection",
    "sanitize_struct",
    "sanitize_untrusted",
    "wrap_untrusted",
    "ROE_TRUSTED_PUBKEY_ENV",
    "RoEVerificationResult",
    "env_trusted_pubkeys",
    "is_within_roe_window",
    "load_roe_file",
    "save_roe_file",
    "sign_roe",
    "verify_roe",
    "GENESIS_HASH",
    "chain_hash",
    "generate_keypair",
    "sign_bytes",
    "verify_bytes",
    "VaultError",
    "read_encrypted_json",
    "write_encrypted_json",
]
