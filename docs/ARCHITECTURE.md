# AI OSINT Hub v3.0.0a4 Architecture

AI OSINT Hub is an Open-Core (`Apache-2.0` core `hub/` + optional commercial `ee/` overlay), offline-first OSINT & authorized Red-Team reconnaissance engine, Entity-Resolved Knowledge Graph (ERKG), visual forensics pipeline, and reporting workbench built around a **deterministic zero-LLM core** and code-enforced defensive boundaries.

## High-Level System Architecture

```mermaid
flowchart LR
    Intake["Text, Structured & --image Seeds\n(hub/intake.py, hub/extractors.py)"] --> Engine["Autonomous Engine\n(hub/investigation/)"]
    Engine -->|Profile, RoE & Scope Gate| Policy["Policy, Signed RoE & SSRF Gate\n(hub/security/{policy,roe,signing}.py)"]
    Policy --> Locator["42-Tool Locator\n(hub/tools/locator.py)"]
    Locator --> Runtime["Hardened Runtime & Builtins\n(shell=False / fetch_safe)"]
    Runtime --> Parsers["Deterministic Parsers\n(hub/tools/parsers/)"]
    Runtime -->|SSRF-safe images| Visuals["Visual Harvester & Reverse Search\n(hub/tools/visual_harvester.py, reverse_image.py)"]
    Parsers --> Ingest["ERKG Resolution & Disambiguation\n(hub/erkg/)"]
    Visuals --> Ingest
    Ingest --> Corr["10 YAML Correlation Rules\n(hub/correlation/)"]
    Ingest --> Store[("SQLite WAL ERKG\n+ Artifacts + media/")]
    Store --> Service["Shared Service Layer\n(hub/service.py)"]
    Service --> CLI["CLI + ProofPack v3\n(hub/cli.py, hub/bundle.py)"]
    Service --> MCP["Stdio MCP + App (`hub/mcp_server.py`)"]
    Service --> Web["Modular FastAPI (`hub/api/`)\n+ Static Workbench (`hub/static/workbench/`)"]
    Service --> Reports["Markdown / JSON / CSP HTML Dossier\n(hub/reporting.py)"]
    Service -.->|"Lazy Dispatch (No Hard Import)"| EE["Optional Commercial EE PDF/DOCX\n(ee/reporting/, ee/licensing.py)"]
    Store -.->|"Quarantined & Opt-In Only"| AI["Optional Hybrid AI\n(Off | fastembed ONNX | Ollama | Cloud)"]
```

## Core Subsystems

### 1. Multi-Clue & Photo Intake + Deterministic ERKG (`hub/intake.py`, `hub/extractors.py`, `hub/erkg/`)
- **Closed Epistemic Status, Policy v2.0.0 & Upstream Lineage (`hub/models.py`, `hub/erkg/confidence.py`):** Every claim carries exactly one of `CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, or `COLLECTION_FAILURE`. Under `ASSESSMENT_POLICY_VERSION = "2.0.0"`, `SEED_SOURCE` (`"seed"`) and `AI_INFERRED` never count as independent collector support; corroboration requires `>= 2` qualifying independent non-seed collectors with documented or `registry_default` reliability `>= 0.40` (and known directness) plus `>= 1` direct origin `>= 0.60` or `>= 2` indirect origins `>= 0.80`, with `all_direct` checking every collector origin before emitting `CONFIRMED`. Mirrors sharing a `canonical_upstream` (e.g., `crt.sh`, `otx.alienvault.com`) collapse to one origin. Legacy stored rows remain unmutated on read and are flagged (`legacy_assessment=True`, `stored_policy_version="legacy/unknown"`).
- **ERKG Graph Ingestion (`hub/erkg/ingestion.py`) vs. External Scanner Ingestion (`hub/ingest/`):** `hub/erkg/ingestion.py` normalizes and resolves native collector `ParseOutput` into SQLite claims/entities inside the case DB, whereas `hub/ingest/` handles external **Nmap XML** (stdlib `pyexpat`), **Nuclei v3 JSON/JSONL**, and **BBOT 2.x/3.0 NDJSON** artifacts via the case-linked engagement ledger (`$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3`) and `case_bridge.py` (pre-mutation RoE/scope checks, explicit domain allow rule for ancillary hostnames, byte-level replay verification, redacted raw artifact custody, and 10-rule correlation trigger).
- **Global Neutrality & Entity Disambiguation (`hub/intake.py`, `hub/erkg/ingestion.py`):** Whole-word person extraction eliminates false substring matches; E.164 `normalize_phone(value, default_region=None)` avoids regional assumptions unless `--default-region` is specified; bare generic first names are not synthesized into usernames when explicit handles/emails exist, and conflicting uncorroborated GitHub profiles do not merge onto seed `PERSON` entities.
- **YAML Attack-Path Correlation (`hub/correlation/`):** 10 deterministic YAML correlation rules evaluate ERKG subgraphs to emit cited `CorrelatedFinding` records (`findings`).
- **Atomic SQLite WAL Store (`hub/erkg/store.py`):** One engine iteration executes inside one transaction (`_claim_pivot_execution`, `_prepare_execution_outcome`, `_commit_pivot_iteration`), with idempotent schema migrations (`SCHEMA_VERSION = "2.0.0"`) and crash-recoverable `in_flight:` claim leases.

### 2. Operational Profiles, Signed RoE, 42-Tool Runtime & Policy (`hub/tools/`, `hub/security/`)
- **3 Operator Profiles (`OperationalProfile`):**
  - `PASSIVE`: Strictly zero target contact (`touches_target=False`; offline local `doc_metadata` inspection permitted).
  - `STANDARD` *(default)*: Passive sources plus direct SSRF-guarded HTTP/TLS/crawl probes; active recon opt-in (`--allow-active-recon`).
  - `DEEP`: Enables authorized active recon and vulnerability scanning (`subfinder`, `nmap`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) inside explicit scope boundaries (`ACTIVE_SCOPE_BOUNDARY_REQUIRED`: `allow_domains`, `allow_ips`, `allow_cidrs`, or signed RoE) while blocking third-party social/CDN infrastructure (`THIRD_PARTY_PLATFORM_HOSTS`) unless explicitly allowlisted, and keeping `INTRUSIVE_BLOCKED` (`hydra`) blocked by default.
- **Signed RoE & Audit Chain (`hub/security/{roe,signing}.py`):** Ed25519 signed `RoEEnvelope` with maintenance windows, `profile_cap`, server-pinned `AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` enforcement, evidence-backed `resolved_domain_ips` plumbing, non-budget-consuming `SCOPE_BLOCKED` skips, and PII-safe digest-only `policy_audit_log` chaining.
- **7-State `AvailabilityReason` & UI Parity:** Distinguishes `ready`, `not_implemented`, `dependency_missing`, `provider_unavailable`, `configuration_missing`, `blocked_by_policy`, and `execution_failed`, mapping `OPTIONAL_UNCONFIGURED` cleanly into `needs_key` (`ready + blocked + needs_key + missing == total`).
- **SSRF, Proxy, Vault & Process Isolation:** `fetch_safe` uses `_PinnedIPBackend` pre-connect IP pinning with IPv4-first multi-IP failover, manual redirect hop verification (`follow_redirects=False`), `socks5h://` offline validation (`trust_env=False`), `proxy_url` credential scrubbing, and `ErrorCode.NETWORK_ERROR` HTTP fallback handling; `hub/security/vault.py` encrypts API credentials at rest with AES-256-GCM v2 envelopes (`vault.key` / `AI_OSINT_HUB_VAULT_KEY`, legacy v1 plaintext compatibility); subprocesses execute with `shell=False`, `stdin=DEVNULL`, minimal env allowlists, `tool_home()` under `$AI_OSINT_HUB_HOME/toolhome/<tool_id>`, and `ffuf_fuzz` URL/wildcard calibration (`prepare_ffuf_url`, `-ac`, `WILDCARD_REPEAT_THRESHOLD = 8`).

### 3. Visual Forensics & Consent-Gated BYOK Reverse-Image Search (`hub/tools/visual_harvester.py`, `reverse_image.py`, `hub/erkg/analytics.py`)
- Seed photos (`--image`, UI dropzone, REST/MCP) and harvested avatars are deduplicated by canonical filename and SHA-256 across storage paths to prevent self-match alerts while preserving genuine cross-platform `pHash`/`dHash` and optional CLIP cosine similarity leads.
- External BYOK reverse-image search (`serpapi`, `tineye`, `reverse_image_search`) requires `allow_external_upload=True` per image, strips EXIF/XMP/GPS metadata via Pillow (`strip_image_metadata`), blocks biometric face-search providers, and emits leads only (`direct=False`, confidence `<= 0.45`).

### 4. Parity Interfaces, ProofPack v3 & Open-Core `ee/` Boundary (`hub/service.py`, `hub/api/`, `hub/bundle.py`, `ee/`)
- **Modular FastAPI (`hub/api/{deps,cases,tools,visuals,ai,bundles,engagements}.py`) & Workbench (`hub/static/workbench/`):** Exact HTTP Host allowlist (`localhost`, `127.0.0.1`, `[::1]`, plus `AI_OSINT_HUB_ALLOWED_HOSTS`), Host/Origin CSRF checks, optional `AI_OSINT_HUB_API_TOKEN` Bearer auth with Web UI unlock modal (`sessionStorage`), strict CSP/`nosniff`/`DENY` and `Cache-Control: no-cache` headers, `/favicon.ico`, streaming upload byte caps, `/healthz`, and disabled web `provision=True` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
- **Lifecycle & Case Parity:** CLI, REST, MCP, and Workbench share `investigate`, `step`, `status`, `graph`, `tools`, `doctor`, `findings`, `report` (MD/JSON/CSP HTML with sequential dynamic section numbering and RoE attestation), `overview`, `visuals`, `upload_visual`, `reverse_image_search`, `cancel`, `rename`, `delete`, `resolve`, `auth`, `analytics`, `timeline`, `diff`, `demo`, `export`, `verify-bundle`, and `import`.
- **ProofPack v3 `.osintcase.zip` & Lazy `ee/` Dispatch:** `export` supports signed `PROOFPACK_FORMAT_VERSION = "3.0.0"` (`manifest.sig`, backward-compatible `BUNDLE_FORMAT_VERSION = "2.0.0"`) and `redact_pii=True`; `verify_bundle` defaults early structural failures to `chain_valid=False`. Apache-2.0 `hub/` never imports `ee/` at top level and dispatches branded PDF/DOCX exports lazily via `importlib.import_module("ee.reporting")` when `ee/` and a valid Ed25519 license (`ee/licensing.py`) are present.
