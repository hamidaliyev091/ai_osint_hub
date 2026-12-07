# AI OSINT Hub v2.2 Architecture

AI OSINT Hub is an autonomous, offline-first OSINT & authorized Red Team reconnaissance engine, Entity-Resolved Knowledge Graph (ERKG), visual forensics pipeline, and reporting workbench built around a **deterministic zero-LLM core** and code-enforced defensive boundaries.

## High-Level System Architecture

```mermaid
flowchart LR
    Intake["Text, Structured & --image Seeds\n(hub/intake.py, hub/extractors.py)"] --> Engine["Autonomous Engine\n(hub/investigation/)"]
    Engine -->|Profile & Scope Gate| Policy["Policy & SSRF Gate\n(hub/security/policy.py)"]
    Policy --> Locator["36-Tool Locator\n(hub/tools/locator.py)"]
    Locator --> Runtime["Hardened Runtime & Builtins\n(shell=False / fetch_safe)"]
    Runtime --> Parsers["Deterministic Parsers\n(hub/tools/parsers/)"]
    Runtime -->|SSRF-safe images| Visuals["Visual Harvester & Reverse Search\n(hub/tools/visual_harvester.py, reverse_image.py)"]
    Parsers --> Ingest["ERKG Resolution & Ingestion\n(hub/erkg/)"]
    Visuals --> Ingest
    Ingest --> Store[("SQLite WAL ERKG\n+ Artifacts + media/")]
    Store --> Service["Shared Service Layer\n(hub/service.py)"]
    Service --> CLI["CLI (`hub/cli.py`)"]
    Service --> MCP["Stdio MCP + App (`hub/mcp_server.py`)"]
    Service --> Web["Modular FastAPI (`hub/api/`)\n+ Static Workbench (`hub/static/workbench/`)"]
    Service --> Reports["Markdown / JSON / CSP HTML Dossier\n(hub/reporting.py)"]
    Store -.->|"Quarantined & Opt-In Only"| AI["Optional Hybrid AI\n(Off | fastembed ONNX | Ollama | Cloud)"]
```

## Core Subsystems

### 1. Multi-Clue & Photo Intake + Deterministic ERKG (`hub/intake.py`, `hub/extractors.py`, `hub/erkg/`)
- **Closed Epistemic Status (`hub/models.py`):** Every claim carries exactly one of `CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, or `COLLECTION_FAILURE`. `SEED_SOURCE` (`"seed"`) is excluded from collector corroboration counts (`>= 2` independent non-seed collectors required for `CORROBORATED`/`CONFIRMED`).
- **Global Neutrality & Boundary Safety:** Whole-word person extraction eliminates false substring matches; E.164 `normalize_phone(value, default_region=None)` avoids regional assumptions unless `--default-region` is specified.
- **Entity Types & Predicates:** Includes `EntityType.VULNERABILITY` and `EdgeType.HAS_VULNERABILITY` alongside domain, IP, ASN, email, phone, person, social profile, repository, hash, and location nodes.
- **Atomic SQLite WAL Store (`hub/erkg/store.py`):** One engine iteration executes inside one transaction (`_claim_pivot_execution`, `_prepare_execution_outcome`, `_commit_pivot_iteration`), with idempotent schema migrations (`title`, `Contradiction.{winning_claim_id, resolution_note, resolved_at}`) and crash-recoverable `in_flight:` claim leases.

### 2. Operational Profiles, 36-Tool Runtime & Policy (`hub/tools/`, `hub/security/`)
- **3 Operator Profiles (`OperationalProfile`):**
  - `PASSIVE`: Strictly zero target contact (`touches_target=False`).
  - `STANDARD` *(default)*: Passive sources plus direct SSRF-guarded HTTP/TLS/crawl probes; active recon opt-in.
  - `DEEP`: Enables authorized active recon and vulnerability scanning (`subfinder`, `nmap`, `gobuster`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) within explicit scope while keeping deny rules and `INTRUSIVE_BLOCKED` (`hydra`) intact.
- **7-State `AvailabilityReason`:** Distinguishes `available`, `not_implemented`, `dependency_missing`, `provider_unavailable`, `config_missing`, `policy_blocked`, and `execution_failed`.
- **SSRF & Process Isolation:** `fetch_safe` checks resolved DNS IPs on initial connect and every manual redirect hop (`allow_redirects=False`); `create_subprocess_exec` runs with `shell=False`, `stdin=DEVNULL`, minimal env allowlists, and process-tree kill on timeout; `tool_home()` defaults under `$AI_OSINT_HUB_HOME/toolhome/<tool_id>`.

### 3. Visual Forensics & Consent-Gated BYOK Reverse-Image Search (`hub/tools/visual_harvester.py`, `reverse_image.py`, `hub/erkg/analytics.py`)
- Seed photos (`--image`, UI dropzone, REST/MCP) and uploads persist immutable `HASH` artifacts, sanitized EXIF/GPS `LOCATION`, sandboxed OCR leads, 64-bit `dHash`/`pHash`, and optional CLIP vectors.
- `correlate_visual_assets()` correlates assets across `exact_sha256`, `perceptual_hash`, and `clip_visual_similarity` with mandatory `lead_disclaimer`.
- External BYOK reverse-image search (`serpapi`, `tineye`, `reverse_image_search` collector) requires `allow_external_upload=True` per image, strips EXIF/XMP/GPS metadata via Pillow (`strip_image_metadata`), blocks biometric face-search providers, and emits leads only (`direct=False`, confidence <= 0.45).

### 4. Parity Interfaces & Hardened Bundles (`hub/service.py`, `hub/api/`, `hub/cli.py`, `hub/mcp_server.py`, `hub/bundle.py`)
- **Modular FastAPI (`hub/api/{deps,cases,tools,visuals,ai,bundles}.py`) & Extracted Workbench (`hub/static/workbench/`):** Host/Origin CSRF checks, optional `AI_OSINT_HUB_API_TOKEN` Bearer auth, strict CSP/nosniff/DENY headers, streaming upload byte caps, `/healthz`, and disabled web `provision=True` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
- **Lifecycle & Case Parity:** CLI, REST, MCP, and Workbench share `investigate`, `step`, `status`, `graph`, `tools`, `doctor`, `report` (MD/JSON/CSP HTML `## 9` Vulns & `## 10` Visuals), `overview`, `visuals`, `upload_visual`, `reverse_image_search`, `cancel`, `rename`, `delete`, `resolve`, `auth {status,set,delete,test}`, `analytics`, `timeline`, `diff`, `demo`, `export`, and `import`.
- **Portable `.osintcase.zip` (`hub/bundle.py`):** Export-only `redact_pii=True` scrubs `PERSON`, GPS `LOCATION`, `EMAIL`, `PHONE`, secrets, and titles inside a temporary SQLite snapshot (omitting raw media unless `--keep-stripped-media`, which re-encodes via `strip_image_metadata`); imports re-validate every extracted image with Pillow.
