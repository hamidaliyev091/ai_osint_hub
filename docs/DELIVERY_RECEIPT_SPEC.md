# Signed Delivery Receipt Specification (`v1.0.0`)

> **Status:** Implemented in `hub/receipt.py` (Card 11) with compatibility fixtures (`tests/fixtures/receipts/`)
> **Applies to:** AI OSINT Hub `hub/` core (Apache-2.0, zero `ee/` dependency)
> **Related contracts:** `hub/security/signing.py`, `hub/bundle.py`, `hub/review.py` (Card 10 `ReviewSnapshot`), `hub/erkg/confidence.py` (`ASSESSMENT_POLICY_VERSION = "2.0.0"`)
> **Open Hold:** **Pre-pilot external cryptographic format review required** before relying on this receipt format for external client, regulatory, or legal delivery (see [Section 10](#10-open-hold--pre-pilot-external-cryptographic-format-review)).

---

## 1. Purpose & Non-Goals

Signed Delivery Receipts provide a lightweight, offline-verifiable, core-only attestation binding:

1. An opaque delivery identifier (`delivery_id`) and Card 10 `ReviewSnapshot.snapshot_fingerprint`,
2. Exact delivered file bytes (report and optional `.osintcase.zip` archive) via byte length and SHA-256,
3. Non-identifying privacy, policy, and limitation metadata (redaction profile, media handling, audit event count, RoE attachment, excluded conflict count, legacy assessment count), and
4. A detached Ed25519 signature over canonical JSON bytes, verified strictly against an independently supplied trusted public key.

**Non-goals in v1.0.0:** key distribution/PKI, certificate chains, revocation lists (CRL/OCSP), RFC 3161 trusted timestamping, multi-signer thresholds, inline/embedded PDF/DOCX signatures, and network-backed verification.

### Explicit Limitation Statement (Mandatory in Verifier Output & UI)

> A delivery receipt proves **only** that the exact delivered file bytes listed in `<prefix>.receipt.json` match the receipt's recorded lengths and SHA-256 digests, and that `<prefix>.receipt.sig` is a valid Ed25519 signature over the receipt's canonical JSON payload under the supplied trust reference. It **never** proves factual truth, legal authorization, engagement completeness, absence of omissions, or adequacy of human review. Any edited output (including a post-delivery edited DOCX, HTML, PDF, or Markdown report) invalidates receipt coverage and **requires fresh review approval and fresh attestation**.

---

## 2. Format Constants & Version Compatibility

| Constant | Value | Status |
|---|---|---|
| `DELIVERY_RECEIPT_FORMAT` | `"ai-osint-hub-delivery-receipt"` | New (Card 11) |
| `DELIVERY_RECEIPT_VERSION` | `"1.0.0"` | New (Card 11) |
| `SUPPORTED_RECEIPT_VERSIONS` | `frozenset({"1.0.0"})` | New (Card 11) |
| `BUNDLE_FORMAT_VERSION` | `"2.0.0"` | **Unchanged** |
| `PROOFPACK_FORMAT_VERSION` | `"3.0.0"` | **Unchanged** |
| `ASSESSMENT_POLICY_VERSION` | `"2.0.0"` | **Unchanged** |
| `SCHEMA_VERSION` | `"2.0.0"` | **Unchanged** |

- Core verification MUST work with **zero `ee/` imports**, **zero original case database**, **zero network access**, and **zero access to the producing workstation**.
- Existing `hub/bundle.py` `.osintcase.zip` formats (`2.0.0` unsigned and `3.0.0` signed ProofPack) remain completely unchanged and continue to verify via `hub.bundle.verify_case_bundle(...)`.

---

## 3. Detached File Layout & Naming

A delivery package is a clean directory containing delivered artifact(s) alongside **exactly one** detached receipt pair sharing an opaque prefix `<prefix>` (`delivery_id`, matching `^dlv_[0-9a-f]{16}$`):

```text
<delivery-dir>/
  dlv_<16hex>-report.<ext>       # optional if archive-only; typically md|json|html|pdf|docx
  dlv_<16hex>.osintcase.zip      # optional; omitted for report-only deliveries
  dlv_<16hex>.receipt.json       # UTF-8 LF pretty-printed JSON payload
  dlv_<16hex>.receipt.sig        # ASCII standard base64 64-byte Ed25519 signature (+ trailing \n)
```

- **Basenames only:** Every `filename` entry in `files` MUST be a single path segment with no `/`, `\`, `:`, `..`, NUL, or control characters, and MUST NOT collide with `<prefix>.receipt.json` or `<prefix>.receipt.sig`.
- **No identifying slugs:** Receipt-bound deliveries MUST use the opaque `delivery_id` prefix rather than a target domain, person name, client name, or case `target_id`.
- **Phase 2 alignment note:** In Card 10 (`hub/review.py::freeze_case_for_delivery`), draft filenames currently default to `{safe_id}-report.{fmt}` and `{safe_id}.osintcase.zip`. Card 11 Phase 2 will switch receipt-bound delivery filenames to the opaque `delivery_id` prefix without changing `hub/bundle.py`'s internal archive format.
- **Ambiguity fails closed:** Zero `*.receipt.json` files → `missing_receipt`. More than one `*.receipt.json` (or mismatched `<prefix>.receipt.json` / `<prefix>.receipt.sig` pairs) → `invalid` / `unexpected_extra_file` (never silently pick one receipt).

---

## 4. Canonical Serialization & Signing Primitive

This specification **reuses `hub/security/signing.py` directly**:

- Key generation / parsing / fingerprinting: `generate_keypair`, `load_private_key`, `parse_public_key`, `key_fingerprint` (`ed25519:<16hex>` = SHA-256 of raw 32-byte Ed25519 public key, first 16 lowercase hex chars).
- Signature primitives: `sign_bytes`, `verify_bytes` (strict base64 validation, decoded signature length strictly `64` bytes, fails closed to `False`).
- Canonical serializer: `canonical_json_bytes(obj)` →
  ```python
  json.dumps(
      obj,
      sort_keys=True,
      separators=(",", ":"),
      ensure_ascii=False,
  ).encode("utf-8")
  ```

### Design Decision: `canonical_json_bytes(receipt_obj)` vs. Raw File Bytes

| Criterion | Option A: `canonical_json_bytes(receipt_obj)` *(Selected)* | Option B: Exact raw bytes of `.receipt.json` (`bundle.py` `manifest.sig`) |
|---|---|---|
| Text-transport resilience (CRLF↔LF, git `autocrlf`, email/JSON pretty-printers) | Survives harmless whitespace and line-ending reformatting | Breaks on any `\n`→`\r\n` conversion or indentation change |
| Semantic tamper detection (any value, key, bool, int, array order, or extra field change) | Invalidates `.receipt.sig` immediately | Invalidates `.receipt.sig` immediately |
| Protection of delivered files (report, archive) | **Exact raw bytes** protected via `bytes` length + SHA-256 in `files[]` | Exact raw bytes protected via `bytes` length + SHA-256 in `files[]` |
| Alignment with existing codebase | Matches `RoEEnvelope.canonical_signable_bytes()` and `PolicyAuditEvent` hash chaining | Matches `manifest.sig` inside binary `.osintcase.zip` containers (where transport cannot rewrite bytes) |
| Implementation caveats | Must forbid floats, duplicate JSON keys, and `NaN`/`Infinity`; not full RFC 8785 (JCS) | Requires binary-safe transfer guarantees for loose `.json` files |

**Selected Contract:**

1. **Signing input:** `sign_bytes(canonical_json_bytes(receipt_payload), private_key)` where `receipt_payload` is the complete parsed JSON object written to `<prefix>.receipt.json` (excluding nothing; the signature is detached in `<prefix>.receipt.sig`).
2. **File output on write:** Write `<prefix>.receipt.json` deterministically using UTF-8, `indent=2`, `sort_keys=True`, `ensure_ascii=False`, single trailing `\n`, `newline="\n"`. Write `<prefix>.receipt.sig` as ASCII standard base64 (88 chars, single trailing `\n`).
3. **Strict JSON parsing rules on verify:**
   - Decode strictly as UTF-8 (`errors="strict"`), rejecting UTF-8 BOM bytes, non-UTF-8 bytes, and trailing garbage after the JSON object.
   - Reject duplicate keys inside any JSON object via `object_pairs_hook`.
   - Reject non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`) via `parse_constant`.
   - Reject floating-point numbers (`isinstance(v, float)`) anywhere in the receipt payload so Python `json.dumps` never diverges from cross-language JSON serializers (such as RFC 8785 JCS).
   - Reject booleans where integers are required (`isinstance(v, bool)` is a subclass of `int` in Python).
   - Strip leading/trailing ASCII whitespace on `<prefix>.receipt.sig` before strict `base64.b64decode(..., validate=True)` and enforce `len(raw_sig) == 64`.
4. **Compatibility fixture:** `tests/fixtures/receipts/12_valid_crlf_reformatted_receipt/` explicitly verifies that CRLF + compact-spaced JSON formatting remains `valid_trusted`, while `07b_tampered_receipt_payload/` verifies that changing even one JSON field invalidates `.receipt.sig`.
5. **Unchanged archive rule:** Inside `<prefix>.osintcase.zip`, `manifest.sig` continues to sign the exact raw bytes of `manifest.json` per `hub/bundle.py`.

---

## 5. Privacy & Zero-Leakage Contract

A receipt payload is safe to store in ticket systems, archival logs, or client-side verification portals. It MUST contain:

- **ZERO** client names or organization names
- **ZERO** workstation paths, usernames, hostnames, or temp directory paths
- **ZERO** raw evidence snippets or entity values
- **ZERO** API keys, tokens, passwords, private keys, or proxy credentials
- **ZERO** identifying target slugs (domains, emails, phones, people, or non-opaque `target_id`s)

Specifically:
- `delivery_id` is generated as `f"dlv_{secrets.token_hex(8)}"` (or non-identifying random opaque token); never derived from `target_id` or client name.
- `limitations.note` is restricted to non-identifying canned or structured summary prose (`<= 500` chars).
- `public_key_b64` is optional informational public key material only (never private key material!).

---

## 6. Receipt Payload Schema (`v1.0.0`)

Top-level object is **closed** (`extra="forbid"`). Any unknown field fails schema validation.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `format` | `string` | Yes | const `"ai-osint-hub-delivery-receipt"` | Format discriminator |
| `receipt_version` | `string` | Yes | `"1.0.0"` (checked against `SUPPORTED_RECEIPT_VERSIONS`) | Schema version; unsupported values emit `unsupported_version` |
| `delivery_id` | `string` | Yes | `^dlv_[0-9a-f]{16}$` | Opaque delivery identifier |
| `snapshot_fingerprint` | `string` | Yes | `^[0-9a-f]{64}$` | Card 10 `ReviewSnapshot.snapshot_fingerprint` |
| `issued_at_utc` | `string` | Yes | ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ` or `+00:00`) | Receipt issuance timestamp |
| `assessment_policy_version` | `string` | Yes | `"2.0.0"` (semver string) | Evidence assessment policy version used when generating the delivery |
| `privacy_policy` | `object` | Yes | Closed object (see below) | Report/archive/media redaction policy |
| `limitations` | `object` | Yes | Closed object (see below) | Non-identifying structured counts & booleans |
| `files` | `array<object>` | Yes | Length `>= 1`, unique `(role, filename)` & unique `filename`, sorted lexicographically by `(role, filename)` | Exact delivered file inventory covered by this receipt |
| `signature_algorithm` | `string` | Yes | const `"ed25519"` | Detached signature algorithm |
| `signer_key_id` | `string` | Yes | `^ed25519:[0-9a-f]{16}$` | SHA-256 fingerprint prefix of signer public key |
| `public_key_b64` | `string` | No | Optional; if present and non-empty, valid standard base64 of exact 32-byte raw Ed25519 public key whose `key_fingerprint` equals `signer_key_id` | **Informational only — NEVER self-trusted** |

### 6.1 `privacy_policy` (closed object)

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `audience` | `string` | Yes | `"client_redacted" \| "internal_review"` | Matches `hub.review.Audience` |
| `report_redacted` | `boolean` | Yes | — | Whether delivered report passed through PII/secret redaction |
| `archive_included` | `boolean` | Yes | — | True iff `files` contains an entry with `role == "archive"` |
| `archive_redacted` | `boolean` | Yes | Must be `false` when `archive_included == false` | Whether included archive was exported with `redact_pii=True` |
| `media_policy` | `string` | Yes | `"omitted" \| "stripped" \| "original"` | Media handling in delivery (`"omitted"` when report-only or redacted without stripped media) |

### 6.2 `limitations` (closed object)

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `excluded_conflict_count` | `integer` | Yes | `>= 0` (not bool) | Active unresolved disagreements excluded from report findings as a reporting choice |
| `legacy_assessment_count` | `integer` | Yes | `>= 0` (not bool) | Claims carrying legacy or unknown reliability/directness provenance |
| `metadata_only_artifact_count` | `integer` | Yes | `>= 0` (not bool) | Artifacts without raw file paths for byte-level verification |
| `truncated_artifact_count` | `integer` | Yes | `>= 0` (not bool) | Artifacts truncated during collection |
| `audit_event_count` | `integer` | Yes | `>= 0` (not bool) | Policy audit events recorded & supplied in the archive (`0` when report-only) |
| `roe_attached` | `boolean` | Yes | Must be `false` when `archive_included == false` | Whether `roe.json` is attached inside the delivered archive |
| `original_evidence_included` | `boolean` | Yes | Must be `false` when `archive_included == false`, `archive_redacted == true`, or `media_policy != "original"` | Whether unredacted original collected evidence bytes are supplied |
| `note` | `string` | Yes | `<= 500` chars, non-identifying | Short structured limitation summary (no client/target/path/evidence text) |

New issuers sign only approved snapshots. The signed limitations note begins
“The issuer recorded approval for this snapshot.” The report shows its status
before the issuer hashes it. Drafts remain unsigned. Approved reports may also
be distributed unsigned.

This is a human-readable disclosure within version 1.0.0. Older receipts still
verify and leave approval unspecified. Verifiers must never infer approval from
prose or signature validity. Verification establishes signer and file integrity
under the chosen trust reference. It cannot establish human review or truth.

### 6.3 `files[]` item (closed object)

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `role` | `string` | Yes | `"report" \| "archive"` | Deliverable role (at most one `"archive"` entry per receipt in v1.0.0) |
| `filename` | `string` | Yes | Basename only (`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`), no `..`, not `*.receipt.json`/`*.receipt.sig` | Exact filename relative to delivery directory |
| `format` | `string` | Yes | e.g. `"md"`, `"json"`, `"html"`, `"pdf"`, `"docx"`, `"osintcase.zip"` | Format token |
| `bytes` | `integer` | Yes | `>= 0` (not bool) | Exact raw byte length |
| `sha256` | `string` | Yes | `^[0-9a-f]{64}$` | Lowercase hex SHA-256 of exact raw file bytes |
| `media_type` | `string` | Yes | Valid MIME type string | Media type of delivered file |

### 6.4 Example Receipt Payload (Synthetic)

```json
{
  "assessment_policy_version": "2.0.0",
  "delivery_id": "dlv_1111111111111101",
  "files": [
    {
      "bytes": 248,
      "filename": "dlv_1111111111111101-report.md",
      "format": "md",
      "media_type": "text/markdown; charset=utf-8",
      "role": "report",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    }
  ],
  "format": "ai-osint-hub-delivery-receipt",
  "issued_at_utc": "2026-12-27T00:00:00Z",
  "limitations": {
    "audit_event_count": 0,
    "excluded_conflict_count": 0,
    "legacy_assessment_count": 0,
    "metadata_only_artifact_count": 0,
    "note": "Report-only synthetic test delivery. Original evidence, audit events, and authorization document are not supplied.",
    "original_evidence_included": false,
    "roe_attached": false,
    "truncated_artifact_count": 0
  },
  "privacy_policy": {
    "archive_included": false,
    "archive_redacted": false,
    "audience": "client_redacted",
    "media_policy": "omitted",
    "report_redacted": true
  },
  "public_key_b64": "<base64-32-byte-ed25519-public-key>",
  "receipt_version": "1.0.0",
  "signature_algorithm": "ed25519",
  "signer_key_id": "ed25519:0000000000000000",
  "snapshot_fingerprint": "0000000000000000000000000000000000000000000000000000000000000000"
}
```

*(Note: real SHA-256 digests and synthetic public key fingerprints appear in `tests/fixtures/receipts/`.)*

---

## 7. Core-Only Offline Verifier Contract (`verify_delivery_package`)

### 7.1 Proposed Signature (Phase 2)

```python
def verify_delivery_package(
    delivery_dir: Path | str,
    *,
    trusted_pubkey: bytes | str | Path | Iterable[Any] | None = None,
    roe_trusted_pubkeys: Any = None,
) -> DeliveryVerificationReport:
    ...
```

- Runs 100% offline with zero `ee/` imports, zero original case DB, and zero external tools.
- Never modifies files in `delivery_dir`.
- Rejects symlinks and directory entries inside `delivery_dir` (never follows links outside the delivery directory).
- Never falls back to `public_key_b64` inside the receipt as a trust root.
- If `delivery_dir` contains any `.osintcase.zip` (listed in `receipt.files` **or** present alongside an absent/missing receipt), independently invokes `hub.bundle.verify_case_bundle(archive_path, trusted_pubkey=trusted_pubkey, roe_trusted_pubkeys=roe_trusted_pubkeys)` so `archive_result` is always reported accurately without transferring archive trust to an unreceipted report.

### 7.2 Signature Trust Decision Table

| `trusted_pubkey` supplied? | `public_key_b64` present? | Key / Fingerprint Match | Crypto Check Result | `signature_status` | `trusted_key_verified` | `self_signed_consistent` |
|---|---|---|---|---|---|---|
| Any | Yes (malformed or fingerprint != `signer_key_id`) | Mismatch / invalid | N/A | `invalid_signature` | `false` | `false` |
| Any | Missing/bad/non-64-byte `.receipt.sig` | N/A | Invalid | `invalid_signature` | `false` | `false` |
| Yes | Any | Pinned key matches `signer_key_id` (and equals `public_key_b64` if set) | Valid | `valid_trusted` | `true` | `true` if embedded matches else `false` |
| Yes | Any | Pinned key matches `signer_key_id` (and equals `public_key_b64` if set) | **Fails** | `invalid_signature` | `false` | `false` |
| Yes | Yes (different key from pinned) | No pinned key matches | Embedded key valid | `signer_unconfirmed` | `false` | `true` |
| Yes | Yes (different key from pinned) | No pinned key matches | Embedded key **fails** | `invalid_signature` | `false` | `false` |
| Yes | No | No pinned key matches `signer_key_id` | Cannot verify | `signer_unconfirmed` | `false` | `false` |
| No | Yes | Matches `signer_key_id` | Valid | `signer_unconfirmed` | `false` | `true` |
| No | Yes | Matches `signer_key_id` | **Fails** | `invalid_signature` | `false` | `false` |
| No | No | No key available | Cannot verify | `signer_unconfirmed` | `false` | `false` |

**Invariant:** `valid == True` **only** when `overall_status == "valid_trusted"` (trusted signature, zero errors, zero missing/changed/extra files, supported version, and archive — if present — passes `verify_case_bundle` with `verified_trusted`).

### 7.3 All 13 Required Conditions & Outcomes

Every `DeliveryVerificationReport` MUST expose all 13 conditions distinctly without conflating them:

| # | Condition / Token | Field / Location | Exact Semantics |
|---|---|---|---|
| 1 | `valid_trusted` | `overall_status`, `signature_status` | Receipt schema valid, version supported, signature verified by supplied `trusted_pubkey`, all listed files exact byte & SHA-256 match, no missing/changed/extra files, archive (if present) independently verified & trusted. |
| 2 | `signer_unconfirmed` | `overall_status`, `signature_status`, `conditions` | Signature consistent with embedded `public_key_b64` (or no key provided to verify), NOT confirmed against any supplied independent `trusted_pubkey`. Never reported as `valid_trusted`. |
| 3 | `invalid_signature` | `overall_status`, `signature_status`, `conditions` | Missing/malformed `.receipt.sig`, corrupted signature bytes, tampered receipt JSON field, duplicate JSON keys, float/NaN/Infinity, malformed `public_key_b64`, or `signer_key_id` mismatch. |
| 4 | `missing_file` | `conditions`, `missing_files[]`, per-file status | One or more filenames listed in `receipt.files` are absent from `delivery_dir`. |
| 5 | `changed_file` | `conditions`, `changed_files[]`, per-file status | One or more files listed in `receipt.files` exist, but raw byte length and/or SHA-256 differs from receipt (covers 1-byte flips, edited HTML, edited DOCX). |
| 6 | `missing_receipt` | `overall_status`, `conditions` | Zero `*.receipt.json` files found in `delivery_dir`. Any `.osintcase.zip` present is still independently inspected for `archive_result`, and any loose report is marked `report_result.status = "unreceipted"`. |
| 7 | `unexpected_extra_file` | `conditions`, `extra_files[]` | Any file or subdirectory present in `delivery_dir` outside `{<prefix>.receipt.json, <prefix>.receipt.sig} ∪ {f.filename for f in receipt.files}`. Fail closed; never silently ignore unlisted files. |
| 8 | `unsupported_version` | `overall_status`, `conditions` | `format != "ai-osint-hub-delivery-receipt"` or `receipt_version` not in `SUPPORTED_RECEIPT_VERSIONS` (e.g. `"2.0.0"`). Reject cleanly without crashing or trying to coerce fields. |
| 9 | `archive_result` | `archive_result.status` | Independent status: `"not_included" \| "valid_trusted" \| "signer_unconfirmed" \| "unsigned" \| "missing_file" \| "changed_file" \| "invalid"`. Includes `bundle_verification` (`VerificationReport` from `hub.bundle.verify_case_bundle`) when archive file is present and readable. |
| 10 | `report_result` | `report_result.status` | Independent status: `"not_included" \| "valid_trusted" \| "signer_unconfirmed" \| "missing_file" \| "changed_file" \| "unreceipted" \| "invalid"`. **HARD RULE:** `archive_result` verification MUST NEVER transfer to a separate unreceipted report. |
| 11 | `audit_events_supplied` | `audit_events_supplied: bool`, `notices[]` | `False` when no archive is included, archive has no `policy_audit_log.jsonl`, or event count is `0`. MUST emit notice **`"No audit events supplied"`**. Cross-check `receipt.limitations.audit_event_count == bundle_verification.chain_event_count` when archive is present. |
| 12 | `authorization_document_supplied` | `authorization_document_supplied: bool`, `notices[]` | `False` when no archive is included, archive lacks `roe.json`, or `receipt.limitations.roe_attached` is `False`. MUST emit notice **`"Authorization document absent"`**. Cross-check `receipt.limitations.roe_attached == bundle_verification.roe_present` when archive is present. |
| 13 | `original_evidence_unavailable` | `original_evidence_unavailable: bool`, `notices[]` | `True` when any of: `archive_included == False`, `archive_redacted == True`, `media_policy in {"omitted", "stripped"}`, `metadata_only_artifact_count > 0`, `truncated_artifact_count > 0`, or `original_evidence_included == False`. MUST emit explicit notice stating original unredacted evidence is unavailable in the delivery package. |

### 7.4 `overall_status` Precedence

When multiple faults occur simultaneously, all applicable tokens appear in `conditions[]`, while `overall_status` reports the highest-severity outcome in this deterministic order:

1. `missing_receipt`
2. `unsupported_version`
3. `invalid_signature`
4. `missing_file`
5. `changed_file`
6. `unexpected_extra_file`
7. `invalid` (structural/cross-check mismatch, e.g. archive internal tamper, `audit_event_count` mismatch, `roe_attached` mismatch, multiple receipts, symlink in directory)
8. `signer_unconfirmed`
9. `valid_trusted`

### 7.5 Per-File Status Interaction with Receipt Trust

- If receipt signature is `valid_trusted` and a listed report file matches exact bytes + SHA-256 → `report_result.status = "valid_trusted"` (even if a separate listed archive file is `missing_file`!).
- If receipt signature is `signer_unconfirmed` and a listed report file matches exact bytes + SHA-256 → `report_result.status = "signer_unconfirmed"`.
- If receipt signature is `invalid_signature` or `unsupported_version`, listed files cannot inherit trust → `report_result.status = "invalid"` (if present) or `"missing_file"` (if absent), while `archive_result` still runs `verify_case_bundle(...)` independently if the archive file is present.
- If `missing_receipt`, a present valid signed `.osintcase.zip` reports `archive_result.status = "valid_trusted"` (reflecting `verify_case_bundle`), while any loose report file reports `report_result.status = "unreceipted"`.

### 7.6 Archive vs. Receipt Cross-Checks

When a listed archive exists and passes ZIP extraction:
- `receipt.limitations.audit_event_count` MUST equal `bundle_verification.chain_event_count` (mismatch → error, `overall_status = "invalid"` unless higher precedence applies).
- `receipt.limitations.roe_attached` MUST equal `bundle_verification.roe_present`.
- `receipt.privacy_policy.archive_redacted` matches archive `manifest.redacted` (checked during Phase 2 implementation when manifest summary is inspected).
- If archive `roe_trust_status != "verified_trusted"` when `roe_attached == True`, record explicit warning/error (do not claim legal authorization!).

### 7.7 `DeliveryVerificationReport` Response Shape (Informative)

```json
{
  "valid": false,
  "overall_status": "signer_unconfirmed",
  "signature_status": "signer_unconfirmed",
  "conditions": ["signer_unconfirmed"],
  "receipt_format": "ai-osint-hub-delivery-receipt",
  "receipt_version": "1.0.0",
  "delivery_id": "dlv_1111111111111101",
  "snapshot_fingerprint": "...",
  "signer_key_id": "ed25519:...",
  "trusted_key_verified": false,
  "self_signed_consistent": true,
  "report_result": {
    "status": "signer_unconfirmed",
    "filename": "dlv_1111111111111101-report.md",
    "bytes_match": true,
    "sha256_match": true,
    "errors": [],
    "warnings": []
  },
  "archive_result": {
    "status": "not_included",
    "filename": null,
    "bytes_match": null,
    "sha256_match": null,
    "bundle_verification": null,
    "errors": [],
    "warnings": []
  },
  "missing_files": [],
  "changed_files": [],
  "extra_files": [],
  "audit_events_supplied": false,
  "authorization_document_supplied": false,
  "original_evidence_unavailable": true,
  "notices": [
    "No audit events supplied",
    "Authorization document absent",
    "Original unredacted evidence is unavailable in this delivery package."
  ],
  "errors": [],
  "warnings": [
    "Receipt signature matches embedded public_key_b64 only; no independent trusted_pubkey verified this signer."
  ],
  "limitation_statement": "A delivery receipt proves signer identity under the supplied trust reference and exact delivered file bytes only. It never proves factual truth, legal authorization, completeness, or human review. Any edited output requires fresh review approval and attestation."
}
```

---

## 8. Compatibility Fixture Matrix (`tests/fixtures/receipts/`)

All fixtures are **100% synthetic**, contain zero client/real data, and store **public keys only** (`trusted_signer.pub`, `untrusted_signer.pub`). No Ed25519 private keys are stored anywhere in the repository. Machine-readable expectations live in `tests/fixtures/receipts/expected_outcomes.json`.

| Fixture Directory | Scenario | Expected `overall_status` | Key Assertions |
|---|---|---|---|
| `01_valid_report_only` | Valid report-only delivery, trusted signer | `valid_trusted` | `report_result=valid_trusted`, `archive_result=not_included`, `audit_events_supplied=false`, `authorization_document_supplied=false`, `original_evidence_unavailable=true` |
| `02_valid_report_and_archive` | Valid report + signed ProofPack v3.0.0 `.osintcase.zip` with audit event & signed RoE | `valid_trusted` | `report_result=valid_trusted`, `archive_result=valid_trusted`, `audit_events_supplied=true`, `authorization_document_supplied=true`, `original_evidence_unavailable=false` |
| `03_tampered_report` | Same-length 1-byte flip in delivered report | `changed_file` | `report_result=changed_file`, SHA-256 mismatch even though byte length matches |
| `04_edited_html_report` | HTML deliverable edited post-signing | `changed_file` | `report_result=changed_file`, byte length + SHA-256 mismatch; fresh approval/attestation required |
| `05_edited_docx_report` | Minimal synthetic `.docx` ZIP edited post-signing | `changed_file` | `report_result=changed_file`, byte length + SHA-256 mismatch; fresh approval/attestation required |
| `06_embedded_key_only_untrusted` | Signed by `untrusted_signer.pub` embedded in `public_key_b64` | `signer_unconfirmed` | Unconfirmed both with no `trusted_pubkey` and with `trusted_signer.pub` |
| `07_invalid_signature` | 1-byte flip in detached `.receipt.sig` | `invalid_signature` | Fails closed; `valid=false` |
| `07b_tampered_receipt_payload` | Field altered inside `.receipt.json` with original `.receipt.sig` | `invalid_signature` | Canonical JSON signing catches semantic tamper |
| `08_missing_listed_file` | Listed archive deleted from delivery folder | `missing_file` | `report_result=valid_trusted`, `archive_result=missing_file` |
| `09_unexpected_extra_file` | Extra unlisted file present in delivery folder | `unexpected_extra_file` | `extra_files=["unlisted-notes.txt"]` |
| `10_unsupported_version` | Signed receipt declaring `receipt_version="2.0.0"` | `unsupported_version` | Rejected cleanly without crash |
| `11_archive_valid_unreceipted_report` | Valid signed `.osintcase.zip` + loose unreceipted report, no receipt files | `missing_receipt` | `archive_result=valid_trusted`, `report_result=unreceipted` (no trust transfer!) |
| `12_valid_crlf_reformatted_receipt` | Valid report-only receipt formatted with CRLF + compact-spaced JSON | `valid_trusted` | Confirms `canonical_json_bytes` transport resilience |

---

## 9. Future Versioning Rules

- Unknown `receipt_version` values MUST fail closed with `unsupported_version`.
- Breaking changes (new required fields, changed canonicalization, changed signature algorithm, changed field semantics) MUST increment the major version (`2.0.0`).
- Verifier implementations for `1.x` remain strict (`extra="forbid"` for `1.0.0`); additive optional fields require an explicit minor version (`1.1.0`) and spec update before acceptance.

---

## 10. Open Hold — Pre-Pilot External Cryptographic Format Review

Before relying on Delivery Receipts for external pilot customers or contractual deliverables, complete an independent cryptographic format review covering:

1. **Canonicalization:** Whether to retain `hub.security.signing.canonical_json_bytes` (with strict float/duplicate-key/BOM rejection) or migrate to RFC 8785 (JCS) or sign raw UTF-8 LF bytes wrapped in a binary envelope (e.g., DSSE / in-toto / COSE).
2. **Algorithm Agility & Key Lifecycle:** Key rotation, revocation/compromise semantics, signer identity binding (out-of-band fingerprint verification vs. Sigstore/Fulcio/X.509), and domain-separation prefixes on signed byte strings (e.g., preventing cross-protocol signature replay between `RoEEnvelope`, `manifest.sig`, and `.receipt.sig`).
3. **Timestamping:** Optional RFC 3161 TSA or transparency log anchoring (deferred to Release 3 in `docs/v3_0_alpha_plan.md`).
4. **Cross-Language Interoperability:** Independent third-party verifier test vectors (Go/Rust/TypeScript/OpenSSL) alongside `tests/fixtures/receipts/`.
