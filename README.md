<div align="center">

# AI OSINT Hub

**Local-first evidence verification, human disagreement review, and offline-verifiable report delivery for investigators and consultancies.**

[![Python](https://img.shields.io/badge/python-3.11%2B-0f766e)](pyproject.toml)
[![Core License](https://img.shields.io/badge/core-Apache--2.0-2563eb)](LICENSE)
[![Storage](https://img.shields.io/badge/storage-local--first%20SQLite%20WAL-334155)](hub/erkg/store.py)
[![Receipts](https://img.shields.io/badge/receipts-offline%20Ed25519%20v1.0.0-1e40af)](docs/DELIVERY_RECEIPT_SPEC.md)
[![AI Default](https://img.shields.io/badge/AI%20default-zero--LLM%20deterministic-16a34a)](hub/models.py)

*Source Independence · Human Disagreement Review · Frozen Approval Snapshot · Best-Effort Per-Export Redaction · Offline Ed25519 Verification*

[Why It Exists](#why-it-exists) · [Visual Walkthrough](#visual-walkthrough) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Trust Boundaries](#trust-boundaries) · [Core vs EE](#core-vs-ee) · [Security](#security) · [RFC and Docs](#rfc-and-docs)

</div>

---

## 45-Second Demo

Unresolved dispute blocks signed delivery → human exclusion & frozen approval snapshot → redacted Ed25519 export → offline `verify-delivery` (`valid_trusted`, `signer_unconfirmed`, and 1-byte edit `changed_file`):

https://github.com/user-attachments/assets/08b22b0d-ef19-4c4b-8c60-f0d4f3a655f4

---

![AI OSINT Hub Disagreement Review displaying conflicting timezone claims, Policy v2.0.0 provenance, and exact-match SHA-256 evidence inspection](docs/assets/workbench-review-hero.png)

*Disagreement review on the synthetic Aurora Meridian case (`Clean Light` theme): conflicting collector outputs (`UTC-05:00` vs. `UTC+00:00`) remain `CONTRADICTED` with side-by-side provenance, SHA-256 raw-artifact byte matching, and explicit exclusion or resolution controls.*

---

## Why It Exists

Most OSINT and recon tools optimize for scraping volume, then leave analysts sorting through unverified JSON dumps, duplicated mirror hits, silent conflicts, and editable deliverables that cannot be proved unaltered after handoff. **AI OSINT Hub** focuses on the engineering gap between raw collection and defensible client delivery:

| Failure Mode | What Goes Wrong in Ad-Hoc Workflows | How AI OSINT Hub Prevents It |
|---|---|---|
| **Circular sourcing** | Two tools query the same upstream dataset (e.g., `crt.sh` or `otx.alienvault.com`) and count it as independent corroboration, or weak/undocumented heuristics inflate claim status. | [`hub/erkg/confidence.py`](hub/erkg/confidence.py) collapses aliases to `canonical_upstream`, excludes `SEED_SOURCE` and `AI_INFERRED`, and requires `>= 2` qualifying independent origins (`documented` or `registry_default`, reliability `>= 0.40`, known directness) before corroboration. |
| **Unresolved contradictions** | Conflicting records (two addresses, two timezones, conflicting ownership) are silently overwritten or auto-picked by highest confidence score. | Contradictory functional claims remain `CONTRADICTED` (`0.30`) and block strict delivery until an operator explicitly adjudicates a winner or records a reporting-only exclusion in `review_decisions.json`—leaving underlying ERKG evidence intact. |
| **Stale approvals** | A reviewer signs off on a draft, then a late tool run, edited artifact, or changed redaction toggle alters the final export without invalidating approval. | [`hub/review.py`](hub/review.py) computes a deterministic `snapshot_fingerprint` binding entities, claims, byte-checked artifacts, conflict dispositions, audience, and redaction flags. Any change transitions `review_state` to `review_changes` and blocks preparation until re-approved. |
| **Unverifiable client handoffs** | Clients receive a standalone report with no cryptographic link to the reviewed snapshot, or assume a signed archive covers a separate edited report. | [`hub/receipt.py`](hub/receipt.py) issues detached Ed25519 delivery receipts (`v1.0.0`) over canonical JSON covering exact byte lengths and SHA-256 digests under opaque `dlv_<16hex>` filenames. Recipients verify offline with zero case DB, AI, or `ee/`—and archive trust never transfers to a separate unreceipted or edited report. |

---

## Visual Walkthrough

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Case Inbox (Clean Light)</strong><br>
      <img src="docs/assets/workbench-inbox.png" alt="Case Inbox showing Aurora Meridian Supply-Chain Attribution with open conflict and reportable claim counts">
      <p>Read-only SQLite summary projection showing review state, open disagreements, reportable vs. stored claim counts, and next action without mutating case state.</p>
    </td>
    <td width="50%" valign="top">
      <strong>Signed Delivery Package (Midnight Slate)</strong><br>
      <img src="docs/assets/workbench-delivery-dark.png" alt="Signed delivery package view in Midnight Slate dark mode listing opaque dlv_ files and SHA-256 digests">
      <p>Frozen snapshot preparation emits opaque <code>dlv_&lt;16hex&gt;</code> report, receipt, and detached <code>.receipt.sig</code> files with exact SHA-256 digests alongside rendered preview.</p>
    </td>
  </tr>
  <tr>
    <td colspan="2" valign="top">
      <strong>Isolated Offline Verification &amp; Explicit Evidence Limits (Midnight Slate)</strong><br>
      <img src="docs/assets/workbench-verify-dark.png" alt="Delivery verification output showing valid_trusted status, exact byte and SHA-256 match, and explicit evidence limit notices">
      <p>Verification checks byte length, SHA-256 digest, and Ed25519 signature against an independently supplied trusted public key while surfacing absent audit events, missing RoE documents, unavailable raw evidence, and post-edit invalidation rules.</p>
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    Ingest["Ingest & Scans\n(Text, --image, Nmap/Nuclei/BBOT)"] --> Origin["Canonical Origin & Policy v2.0.0\n(hub/erkg/confidence.py)"]
    Origin --> Review["Disagreement Review\n(Adjudicate or Exclude in review_decisions.json)"]
    Review --> Freeze["Frozen Review Snapshot\n(SQLite backup + TOCTOU fingerprint check)"]
    Freeze --> Deliver["Redacted Report + Detached Ed25519 Receipt\n(Opaque dlv_<16hex> package + optional .osintcase.zip)"]
    Deliver --> Verify["Isolated Offline Verification\n(Zero DB, Zero AI, Zero EE, Zero Network)"]
```

Under the delivery layer sits a deterministic, local-first investigation core:
- **42-Capability Runtime ([`hub/tools/`](hub/tools/capabilities.py)):** 36 passive/direct probes, 5 active recon/audit tools (`DEEP` or opt-in `--allow-active-recon` within scope), and 1 policy-blocked capability (`hydra`, `INTRUSIVE_BLOCKED`), tracked through 7-state `AvailabilityReason`.
- **External Scanner Ingestion & Correlation ([`hub/ingest/`](hub/ingest/), [`hub/correlation/`](hub/correlation/)):** Zero-dependency `pyexpat` Nmap XML streaming, Nuclei v3 JSON/JSONL, and BBOT 2.x/3.0 NDJSON ingestion with default-deny `ScopeGate`, ingest-time secret redaction, 10 deterministic YAML correlation rules, and SARIF / Markdown / Ghostwriter export.
- **Interface Parity ([`hub/service.py`](hub/service.py)):** Shared service layer backing the CLI (`hub.cli`), modular FastAPI Workbench (`hub/api/`, vanilla JS/CSS/HTML with 4 themes and zero external runtime CDNs), and a 22-tool stdio MCP server + MCP App (`hub/mcp_server.py`).
- **Optional Quarantined AI (`hub/ai/`):** Off by default (`enabled=False`). When opted into (`fastembed` ONNX, local Ollama/LM Studio, or cloud BYOK), external strings and OCR/EXIF text are wrapped in `<untrusted_*>` delimiters and tagged `AI_INFERRED`, never eligible to corroborate or confirm claims.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for subsystem internals.

---

## Quickstart

### 1. Install (Python 3.11+, Zero External LLM Required)

> **Wheel vs. fixtures:** The published OSS wheel (`ai_osint_hub-3.0.1-py3-none-any.whl`) on the [`v3.0.1` release page](https://github.com/hamidaliyev091/ai_osint_hub/releases/tag/v3.0.1) ships `hub/` only and intentionally excludes sample fixtures and test keys. To run the fixture walkthrough below, clone the pinned `v3.0.1` tag or download the [`v3.0.1` source archive](https://github.com/hamidaliyev091/ai_osint_hub/archive/refs/tags/v3.0.1.zip).

**Bash on Linux or macOS**

```bash
git clone --branch v3.0.1 --depth 1 https://github.com/hamidaliyev091/ai_osint_hub.git
cd ai_osint_hub
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

**Windows PowerShell 5.1**

```powershell
git clone --branch v3.0.1 --depth 1 https://github.com/hamidaliyev091/ai_osint_hub.git
Set-Location ai_osint_hub
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

*(For optional built-in offline embeddings, install `python -m pip install -e ".[local-ai]"`.)*

### 2. Instant Zero-Setup Offline Receipt Verification

Verify a synthetic delivery package (`report + signed ProofPack archive`) straight from the repository with zero database, signing key generation, or network access:

```bash
python -m hub.cli verify-delivery tests/fixtures/receipts/02_valid_report_and_archive \
  --trusted-pubkey tests/fixtures/receipts/trusted_signer.pub
```

```powershell
python -m hub.cli verify-delivery tests\fixtures\receipts\02_valid_report_and_archive --trusted-pubkey tests\fixtures\receipts\trusted_signer.pub
```

```text
VALID Delivery dlv_1111111111111102 status=valid_trusted sig=valid_trusted report=valid_trusted archive=valid_trusted
  signed_note: Synthetic report plus signed ProofPack v3.0.0 fixture archive.
  note: A delivery receipt proves signer identity under the supplied trust reference and exact delivered file bytes only. It never proves factual truth, legal authorization, completeness, or human review. Any edited output requires fresh review approval and attestation.
```

#### Verify It Catches Tampering & Untrusted Keys

Copy the fixture to a temporary directory first so you do not modify the repo, then confirm both expected failures exit with code `1`:

```bash
tmp=$(mktemp -d)
cp -r tests/fixtures/receipts/02_valid_report_and_archive "$tmp/pkg"
python -m hub.cli verify-delivery "$tmp/pkg"                          # -> INVALID ... status=signer_unconfirmed (exit 1)
printf ' ' >> "$tmp/pkg/dlv_1111111111111102-report.md"
python -m hub.cli verify-delivery "$tmp/pkg" \
  --trusted-pubkey tests/fixtures/receipts/trusted_signer.pub        # -> INVALID ... status=changed_file (exit 1)
rm -rf "$tmp"
```

```powershell
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("ai-osint-check-" + [guid]::NewGuid().ToString("N")))
Copy-Item -Recurse tests\fixtures\receipts\02_valid_report_and_archive (Join-Path $tmp 'pkg')
python -m hub.cli verify-delivery (Join-Path $tmp 'pkg')             # -> INVALID ... status=signer_unconfirmed (exit 1)
Add-Content -Path (Join-Path $tmp 'pkg\dlv_1111111111111102-report.md') -Value ' ' -NoNewline
python -m hub.cli verify-delivery (Join-Path $tmp 'pkg') --trusted-pubkey tests\fixtures\receipts\trusted_signer.pub  # -> INVALID ... status=changed_file (exit 1)
Remove-Item -Recurse -Force $tmp
```

Without `--trusted-pubkey`, the verifier refuses to auto-trust the embedded `public_key_b64` (`status=signer_unconfirmed`). Appending 1 byte to `dlv_1111111111111102-report.md` fails closed with `status=changed_file`.

> *Redaction is best-effort, so review every export before sharing it. A signature proves who signed the exact files, not that the findings are true.*

### 3. Seed Demo, Review in Workbench & Issue a Signed Delivery

Generate an Ed25519 signing keypair, seed the offline synthetic Aurora Meridian case, and open the Workbench:

```bash
python -m hub.cli roe keygen --out signer.pem --pub-out signer.pub
python -m hub.cli demo

AI_OSINT_HUB_SIGNING_KEY_PATH="$PWD/signer.pem" python -m hub.cli web --open
```

```powershell
python -m hub.cli roe keygen --out signer.pem --pub-out signer.pub
python -m hub.cli demo
$env:AI_OSINT_HUB_SIGNING_KEY_PATH = Join-Path $PWD 'signer.pem'
python -m hub.cli web --open
```

Inside the Workbench (`127.0.0.1:8000`):
1. Open **Aurora Meridian Supply-Chain Attribution** from the Case Inbox (`Needs review`).
2. Under **Disagreement review**, adjudicate or exclude the open timezone conflict (`UTC-05:00` vs. `UTC+00:00`).
3. Switch to **Delivery**, click **Approve current selection**, check **Request server signing**, and click **Prepare delivery package** to download the opaque `dlv_<16hex>` files — or issue the delivery directly from the CLI once approved:

```bash
python -m hub.cli prepare-delivery case_demo_aurora \
  --out ./delivery \
  --format html \
  --sign-key ./signer.pem \
  --trusted-pubkey ./signer.pub
```

```powershell
python -m hub.cli prepare-delivery case_demo_aurora --out .\delivery --format html --sign-key .\signer.pem --trusted-pubkey .\signer.pub
```

A draft uses `--allow-draft` and cannot be signed. Approve the current selection before requesting a signature.

*(Running `prepare-delivery` in strict mode before resolving or excluding conflicts fails closed with `ERROR: cannot freeze case in state 'needs_review'`.)*

### 4. Verify Delivered Files in Complete Isolation

Move `./delivery` and `./signer.pub` to another machine—or point `AI_OSINT_HUB_HOME` at an empty directory with no case DB and no private key—and verify:

```bash
python -m hub.cli verify-delivery ./delivery --trusted-pubkey ./signer.pub
```

```powershell
python -m hub.cli verify-delivery .\delivery --trusted-pubkey .\signer.pub
```

```text
VALID Delivery dlv_84ebf327f0f2bb44 status=valid_trusted sig=valid_trusted report=valid_trusted archive=not_included
  notice: No audit events supplied
  notice: Authorization document absent
  notice: Original unredacted evidence is unavailable in this delivery package.
  note: A delivery receipt proves signer identity under the supplied trust reference and exact delivered file bytes only. It never proves factual truth, legal authorization, completeness, or human review. Any edited output requires fresh review approval and attestation.
```

---

## Trust Boundaries

### What a Valid Delivery Receipt Proves vs. Does NOT Prove

| A `valid_trusted` Receipt **Proves** | A `valid_trusted` Receipt **Does NOT Prove** |
|---|---|
| The exact raw bytes of every listed file in `files[]` match the recorded byte counts and SHA-256 digests (`changed_file`, `missing_file`, and `unexpected_extra_file` all fail closed). | **Factual truth** of the underlying intelligence claims or adequacy of the investigator's judgment. |
| `<prefix>.receipt.sig` is a valid Ed25519 signature over `canonical_json_bytes(receipt_payload)` under the **independently supplied** `trusted_pubkey` (`public_key_b64` inside the receipt is informational only and never self-trusted). | **Legal authorization / Rules of Engagement** unless an included archive's `roe.json` separately verifies against a pinned `roe_trusted_pubkeys` root. |
| Reported privacy flags, excluded conflict count, legacy assessment count, and `snapshot_fingerprint` match the payload signed at issuance. | **Investigation completeness** or absence of uncollected/omitted sources. |
| Any included `.osintcase.zip` ProofPack archive passed `hub.bundle.verify_case_bundle` independently (and never transfers trust to a separate unreceipted report). | **Key non-revocation or non-superseding**: v1.0.0 offline verification is stateless and includes no CRL/OCSP, key discovery PKI, or RFC 3161 TSA timestamping. |

Any post-delivery edit—including a 1-byte change in HTML, Markdown, JSON, PDF, or re-saved DOCX—invalidates receipt coverage (`changed_file`) and requires fresh review approval and re-issuance.

### Transparent Note on Policy v2.0.0 Confidence Scoring

In [`hub/erkg/confidence.py`](hub/erkg/confidence.py), `ASSESSMENT_POLICY_VERSION = "2.0.0"` intentionally separates **support eligibility** from **numerical scoring**:
- `SEED_SOURCE` (`"seed"`) and `AI_INFERRED` never qualify as independent collector support.
- Qualifying origins require `documented` or `registry_default` reliability `>= 0.40` and non-`unknown` directness (`confidence_hint` / `unknown` never qualify).
- Corroboration requires `>= 2` distinct canonical upstream origins AND (`>= 1` direct qualifying origin `>= 0.60` OR `>= 2` indirect qualifying origins `>= 0.80`).
- `CONFIRMED` requires `confidence >= 0.90` and `all_direct=True` evaluated across **every** collector origin on the claim (including non-qualifying ones), so indirect evidence cannot be dropped to manufacture confirmation.
- Legacy stored claim rows from earlier databases are never silently mutated on read (`legacy_assessment=True`, `stored_policy_version="legacy/unknown"`).

**These thresholds and scores (`0.30` contradicted, `0.65` single-source cap, `0.85–0.99` corroborated, `0.90` confirmed cutoff) are deterministic engineering heuristics built to stop circular-source inflation—not calibrated statistical probabilities of ground truth.**

---

## Core vs EE

| Capability | Open-Source Core (`hub/`, Apache-2.0) | Enterprise Edition (`ee/`, Commercial) |
|---|:---:|:---:|
| Case Inbox, Disagreement Review & `ReviewSnapshot` Freeze | Included | Included via Core |
| Policy v2.0.0 Canonical Provenance & 10 YAML Correlation Rules | Included | Included via Core |
| Markdown, JSON & Strict-CSP HTML Reports (Zero Silent Truncation) | Included | Included via Core |
| Detached Ed25519 Delivery Receipts (`v1.0.0`) & Offline Verifier | Included | Included via Core |
| ProofPack v3 `.osintcase.zip` Export, Verification & Signed RoE | Included | Included via Core |
| 42-Tool Runtime, Nmap/Nuclei/BBOT Ingest, CLI, FastAPI & 22-Tool MCP | Included | Included via Core |
| White-Label ReportLab PDF & Editable `python-docx` DOCX Renderers | — | Included (`BrandingConfig`, TLP, Pillow-validated logos) |
| Offline Ed25519 Commercial Licensing (`ee/licensing.py`) | — | Included (vendor-pinned public key at runtime entry points) |

The Apache-2.0 package boundary is enforced in CI (`.github/workflows/ci.yml`): AST verification confirms **zero** top-level `ee` imports anywhere in `hub/`, and `pyproject.toml` (`include = ["hub*"]`) builds a clean OSS wheel verified in an isolated temporary virtual environment outside the checkout.

---

## Security

Operational controls are enforced in Python and ASGI middleware rather than prompt text ([SECURITY.md](SECURITY.md)):

- **Loopback-First Workbench & Strict Host/Origin Enforcement:** `serve` and `web` bind to `127.0.0.1` by default and reject non-loopback binds without `AI_OSINT_HUB_API_TOKEN` (unless `--unsafe-no-auth` is passed explicitly). HTTP requests are checked against an exact `Host` allowlist (`localhost`, `127.0.0.1`, `[::1]`, extendable via `AI_OSINT_HUB_ALLOWED_HOSTS`), mutating `/api/*` calls enforce Host/Origin CSRF (`403`), and `POST /api/doctor` blocks `provision=true` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
- **Passive Defaults, Scope Gates & SSRF IP Pinning:** `STANDARD` keeps active recon opt-in; `DEEP` requires explicit scope boundaries (`allow_domains`, `allow_ips`, `allow_cidrs`, or signed RoE) and blocks `THIRD_PARTY_PLATFORM_HOSTS`; `INTRUSIVE_BLOCKED` capabilities never auto-spawn. Network collectors and cloud AI endpoints use `_PinnedIPBackend` pre-connect IP pinning (`follow_redirects=False`, `trust_env=False`), block local DNS leaks under `socks5h://`, and execute external tools with `shell=False` and `stdin=DEVNULL`.
- **Credential Vault & Privacy Redaction:** API secrets at rest use AES-256-GCM v2 envelope encryption (`hub/security/vault.py`, `0600` permissions, legacy v1 compatibility). `--redact-pii` remaps exported record/entity IDs and blinds pre-redaction digests per export while scrubbing `PERSON`, `EMAIL`, `PHONE`, GPS coordinates, tokens, EXIF identity metadata, and workstation file paths (`[REDACTED:LOCAL_PATH]`). Automated PII redaction is **best-effort and requires human review before external release** because pattern- and entity-based scrubbing cannot guarantee zero leakage in arbitrary free text.
- **Fail-Closed Sidecars & Honest Output Bounds:** Corrupt `review_decisions.json` blocks both strict and draft delivery (`409` / error) so exclusions are never silently dropped; stale or corrupt `latest_receipt_ref.json` sidecars surface explicit warnings; approved MD/HTML/JSON deliverables emit all reportable claims without silent truncation, and bounded JSON/UI slices display explicit omission notices.
- **Zero-Copyleft Container Targets:** Commercial Docker profiles (`core`, `recon`, `ee`, `UID 10001`) exclude NPSL/GPL/AGPL binaries; copyleft tools belong on BYO hosts or opt-in `Dockerfile.community-oss`.

---

## RFC and Docs

Independent review of the **Signed Delivery Receipt Format (`v1.0.0`)** is explicitly requested before relying on receipts for external client, legal, or regulatory deliverables ([docs/DELIVERY_RECEIPT_SPEC.md](docs/DELIVERY_RECEIPT_SPEC.md)):

- **Open Cryptographic Review Areas ([Section 10](docs/DELIVERY_RECEIPT_SPEC.md#10-open-hold--pre-pilot-external-cryptographic-format-review)):** Canonicalization tradeoffs (`canonical_json_bytes` with strict no-float / no-duplicate-key / no-BOM parsing vs. RFC 8785 JCS or DSSE / COSE envelopes), explicit domain-separation prefixes across `RoEEnvelope` / `manifest.sig` / `.receipt.sig`, key rotation and revocation semantics, and cross-language verifier vectors against [`tests/fixtures/receipts/`](tests/fixtures/receipts/README.md).
- **Documentation & Governance:**
  - [Signed Delivery Receipt Spec v1.0.0](docs/DELIVERY_RECEIPT_SPEC.md) · [Architecture Overview](docs/ARCHITECTURE.md) · [MCP Integration Guide](docs/MCP_USAGE.md)
  - [Security Policy & Threat Model](SECURITY.md) · [Changelog](CHANGELOG.md) · [Contributing Guide](CONTRIBUTING.md) · [Live-Fire Friction Log](docs/live_fire_friction_log.md)
  - [Apache-2.0 License](LICENSE) · [Open-Core Notice](NOTICE) · [Third-Party Licenses](THIRD_PARTY_LICENSES.md) · [Agent Operating Contract](AGENTS.md)
- **Format & Compatibility Constants (`pyproject.toml`):** Package `3.0.1` · `SCHEMA_VERSION = "2.0.0"` · `DOSSIER_VERSION = "2.0.0"` · `BUNDLE_FORMAT_VERSION = "2.0.0"` · `PROOFPACK_FORMAT_VERSION = "3.0.0"` · `ASSESSMENT_POLICY_VERSION = "2.0.0"` · `DELIVERY_RECEIPT_VERSION = "1.0.0"`.
