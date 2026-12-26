<div align="center">

# AI OSINT Hub

**Autonomous, Evidence-Backed OSINT & Authorized Red-Team Workbench & Knowledge Graph**

[![CI](https://github.com/hamidaliyev091/ai_osint_hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hamidaliyev091/ai_osint_hub/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hamidaliyev091/ai_osint_hub?color=2563eb)](https://github.com/hamidaliyev091/ai_osint_hub/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0%20core%20%2B%20commercial%20ee-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-0f766e)](pyproject.toml)
[![Tools](https://img.shields.io/badge/collectors-42%20hardened%20tools-334155)](#42-tool-capability-matrix)
[![AI Mode](https://img.shields.io/badge/AI%20default-zero--LLM%20deterministic-16a34a)](#optional-ai--visual-correlation)

*Entity-Resolved Knowledge Graph (SQLite/WAL) · Signed Rules of Engagement & ProofPack v3 · YAML Attack-Path Correlation · 42 Hardened Collectors · White-Label PDF/DOCX Deliverables (`ee/`)*

</div>

---

## Why AI OSINT Hub?

Most OSINT and recon scripts dump disconnected JSON blobs and break silently on real targets. **AI OSINT Hub v3.0.0a4** (`Apache-2.0` core + optional commercial `ee/` overlay) unifies deterministic intelligence collection, signed consultancy Rules of Engagement (RoE), external scanner ingestion (`hub/ingest/`), cryptographic ProofPack v3 exports, YAML attack-path correlation, and client-ready deliverables inside an auditable Knowledge Graph:

- **Epistemic Rigor (`hub/models.py`, `hub/erkg/`)**: Every non-hypothesis claim cites at least one immutable `EvidenceArtifact` (SHA-256 raw hash) with closed 6-state status (`CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, `COLLECTION_FAILURE`). Seed intake never inflates independent collector corroboration.
- **Explicit Operational Profiles (`PASSIVE` / `STANDARD` / `DEEP`)**:
  - `PASSIVE`: Strictly zero-target-touch sources (`touches_target=False`).
  - `STANDARD` *(default)*: Passive sources plus SSRF-guarded direct HTTP/TLS/crawl probes; active recon opt-in via `--allow-active-recon`.
  - `DEEP`: Activates all authorized reconnaissance & vulnerability capabilities (`subfinder`, `nmap`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) inside explicit scope boundaries (`allow_domains`, `allow_ips`, `allow_cidrs`, or signed RoE) while blocking third-party platform infrastructure (`THIRD_PARTY_PLATFORM_HOSTS`) unless explicitly allowlisted, honoring deny rules, and keeping unrequested credential brute-force blocked.
- **First-Class Image Intake & BYOK Reverse-Image Search (`--image`, `hub/tools/visual_harvester.py`, `hub/tools/reverse_image.py`)**: Seed or upload PNG/JPEG/WebP photos to extract sanitized EXIF/GPS, run sandboxed OCR, correlate perceptual hashes (`pHash`/`dHash`) + optional CLIP cosine embeddings with canonical file deduplication, and trigger explicit-consent, EXIF-stripped BYOK reverse-image search (`serpapi`, `tineye`).
- **Neutral Multi-Clue Intake (`hub/intake.py`, `hub/extractors.py`)**: Worldwide phone normalization (`--default-region` opt-in), boundary-safe person/handle extraction with generic first-name disambiguation, and bounded transliterated hypotheses.
- **Production Security & Workbench Parity (`hub/api/`, `hub/bundle.py`)**: Host/Origin CSRF checks, optional `AI_OSINT_HUB_API_TOKEN` Bearer auth with Workbench unlock modal, loopback-first server binding, HTML dossier CSP headers, 4 themes, Ed25519 ProofPack v3 exports (`--sign-key` / `verify-bundle`), and export-only `.osintcase.zip --redact-pii` (scrubbing `PERSON`/GPS/`EMAIL`/`PHONE`/secrets and omitting raw media unless `--keep-stripped-media` is given).

---

## Workbench Tour

| **Subject Overview (Accounts, Findings & Alerts)** | **Visuals & Photos (pHash Matching & EXIF Forensics)** |
| :---: | :---: |
| ![Overview Tab](docs/assets/workbench-overview.png) | ![Visuals & Photos Tab](docs/assets/workbench-visuals.png) |
| **Interactive Entity-Resolved Graph (`cose` + Inspector)** | **Evidence-Cited Dossier & Bundle Export** |
| ![Graph Tab](docs/assets/workbench-graph.png) | ![Dossier Tab](docs/assets/workbench-dossier.png) |

---

## 30-Second Quickstart

### 1. Local Install (Zero Ollama / LM Studio Required)

```bash
git clone https://github.com/hamidaliyev091/ai_osint_hub.git
cd ai_osint_hub
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -e .

# Seed offline interactive demo & launch Web UI
python -m hub.cli demo
python -m hub.cli web --open
```

Optional built-in offline embeddings (`fastembed` ONNX Runtime):

```bash
python -m pip install -e ".[local-ai]"
```

### 2. Docker (Non-Root Commercial-Safe Targets, `UID 10001`)

```bash
# Require bearer auth token before starting container
export AI_OSINT_HUB_API_TOKEN="replace-with-strong-random-token"
docker compose --profile core up --build          # pure Apache-2.0 core
docker compose --profile recon up --build         # permissive recon binaries only
docker compose --profile community-oss up --build # opt-in OSS image with GPL/NPSL tools
```

### 3. CLI & MCP Parity

```bash
python -m hub.cli doctor --no-smoke          # 42-tool inventory check
python -m hub.cli roe keygen --out roe_priv.pem --pub roe_pub.b64
python -m hub.cli investigate "example.com" --profile deep --roe roe.json --trusted-pubkey roe_pub.b64 --allow-domain example.com --report html --out dossier.html
python -m hub.cli findings case_demo_aurora --json
python -m hub.cli export case_demo_aurora --redact-pii --sign-key roe_priv.pem --out aurora.osintcase.zip
python -m hub.cli verify-bundle aurora.osintcase.zip --pubkey roe_pub.b64 --require-signature
python -m hub.cli mcp-config --client antigravity
```

---

## System Architecture

```mermaid
flowchart LR
    Intake["Text, Structured & --image Seeds"] --> Engine["Autonomous Pivot Engine"]
    Engine -->|Profile, RoE & Scope Gate| Runtime["Hardened 42-Tool Runtime"]
    Runtime --> Parsers["Deterministic Parsers"]
    Runtime -->|SSRF-Safe fetch_safe| Visuals["Visual Harvester + pHash/CLIP"]
    Parsers --> ERKG["ERKG Resolution & Disambiguation"]
    Visuals --> ERKG
    ERKG --> Correlation["10 YAML Correlation Rules"]
    ERKG --> Store[("SQLite WAL + media/")]
    Store --> Service["Shared Service Layer (`hub/service.py`)"]
    Service --> CLI["CLI (`hub/cli.py`) & ProofPack v3"]
    Service --> Web["Modular FastAPI (`hub/api/`) + Workbench"]
    Service --> MCP["Stdio MCP + App (`hub/mcp_server.py`)"]
    Service -.->|"Lazy Dispatch"| EE["Optional EE PDF/DOCX (`ee/`)"]
    Store -.->|"Opt-In & Quarantined"| AI["AI Mode: Off | ONNX | Ollama | Cloud"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for deep technical details on operational profiles, ERKG confidence rules, bundle verification, and graph analytics.

---

## Security & Epistemic Model

Security controls live in code rather than prompt text ([SECURITY.md](SECURITY.md)):

- **Zero-Shell Subprocess Runtime (`hub/tools/runtime.py`)**: All binaries run via `create_subprocess_exec(*argv)` (`shell=False`, `stdin=DEVNULL`) with scrubbed environment variables and process-tree kill on timeout.
- **Code-Enforced Scope, Signed RoE & Profiles (`hub/security/{policy,roe}.py`)**: `PASSIVE` excludes all `touches_target=True` probes; `STANDARD` keeps active recon opt-in; `DEEP` authorizes active recon/vuln scans inside explicit scope (`allow_domains`/`allow_ips`/`allow_cidrs` or signed Ed25519 `RoEEnvelope` pinned via `AI_OSINT_HUB_ROE_TRUSTED_PUBKEY`) while blocking third-party platforms (`THIRD_PARTY_PLATFORM_HOSTS`) unless explicitly allowlisted; `INTRUSIVE_BLOCKED` capabilities (`hydra`) never auto-spawn; policy decisions log to a PII-safe digest hash chain.
- **Web API & Vault Hardening (`hub/api/deps.py`, `hub/cli.py`, `hub/security/vault.py`)**: Exact HTTP Host allowlist (`localhost`, `127.0.0.1`, `[::1]`, plus optional `AI_OSINT_HUB_ALLOWED_HOSTS`), non-loopback `serve`/`web` requires `AI_OSINT_HUB_API_TOKEN` (Bearer `hmac.compare_digest` + Web UI unlock modal) or `--unsafe-no-auth`; cross-origin mutating requests are rejected (`403` CSRF); `POST /api/doctor` blocks `provision=true` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`; streaming upload caps enforce 5 MB image and 50 MB/75 MB bundle limits; API credentials at rest use AES-256-GCM v2 envelope encryption (`hub/security/vault.py`, with legacy v1 plaintext compatibility).
- **SSRF, Proxy, XSS & Bundle Hardening (`hub/tools/builtin/_http.py`, `hub/reporting.py`, `hub/bundle.py`)**: Per-hop pre-connect IP pinning (`_PinnedIPBackend`, IPv4-first failover) blocks loopback/private/link-local targets including across redirects, with zero local DNS leaks under `socks5h://`; `repo_secrets` masks tokens pre-persistence and `doc_metadata` enforces a 25 MiB decompression cap + XXE rejection; standalone HTML dossiers emit strict CSP and zero `innerHTML`/`backdrop-filter`; ProofPack v3 `.osintcase.zip` verifies Ed25519 `manifest.sig` and defaults early failures to `chain_valid=False`.

---

## External Scanner Ingestion & Engagement Ledger (`hub/ingest/`)

AI OSINT Hub ingests external scanner outputs — **Nmap XML** (zero-dependency streaming `pyexpat`), **Nuclei v3 JSON/JSONL**, and **BBOT 2.x/3.0 NDJSON** — into a case-linked SQLite WAL engagement ledger (`$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3`) and projects scope-checked findings into Case ERKG graphs with redacted raw artifact custody, pre-mutation RoE/scope enforcement (explicit domain allow rule required for ancillary hostnames), byte-level replay verification, and 3-tier deduplication:

```bash
python -m hub.cli ingest case <case_id> scan.xml --scanner nmap
python -m hub.cli ingest scan <engagement_id> nuclei.jsonl --scanner nuclei
python -m hub.cli ingest export <engagement_id> --format sarif --out findings.sarif
```

Empty or whitespace-only `.jsonl`/`.ndjson` files (such as zero-hit Nuclei/BBOT runs) are accepted cleanly in both the case bridge and Workbench UI with an explicit scanner hint.

## Interface Capability Matrix

| Capability | CLI | REST API | MCP (22 tools) | Workbench UI |
|---|:---:|:---:|:---:|:---:|
| Investigate / Step / Status / Graph | Yes | Yes | Yes | Yes |
| Findings (10 YAML rules) / Report (MD/JSON/HTML) | Yes | Yes | Yes | Yes |
| Branded PDF/DOCX (`ee/` + pinned vendor key) | Yes | Yes | — | Yes |
| Tools / Doctor / Analytics / Timeline / Diff | Yes | Yes | Yes | Yes |
| Visuals / Upload / Consent-Gated Reverse Image | Yes | Yes | Yes | Yes |
| Cancel / Rename / Delete / Resolve Contradiction | Yes | Yes | Yes | Yes |
| ProofPack v3 Bundle Verify (`verify-bundle`) | Yes | Yes | Yes | — |
| ProofPack v3 / Archive Export & Bundle Import | Yes | Yes | — | Yes* |
| External Scanner Case Import (`hub/ingest/`) | Yes | Yes | — | Yes |
| Engagement Ledger (`/api/v1/engagements/*`, SARIF/MD/GW) | Yes | Yes | — | — |
| RoE Keygen / Sign / Verify (`hub.cli roe`) | Yes | — | — | — |

*\*The Workbench triggers unsigned `.osintcase.zip` archive downloads; Ed25519 `--sign-key` signing runs via CLI.*

## Optional AI & Visual Correlation

| Mode | Dependency | What It Does |
|---|---|---|
| **Off (Default)** | None | 100% deterministic OSINT/recon engine, EXIF/OCR, `pHash`/`dHash` clustering |
| **Built-in Local AI** | `.[local-ai]` (`fastembed` ONNX) | Offline semantic embeddings + CLIP cosine visual similarity leads |
| **Local Ollama / LM Studio** | Local daemon (`gemma4`, `qwen2.5vl`) | Quarantined case reflection, entity extraction, contradiction synthesis |
| **Cloud BYOK** | API key (`Gemini` / `DeepSeek` / OpenAI-compat) | Remote synthesis with automatic secret redaction & `<untrusted_*>` quarantine |

---

## 42-Tool Capability Matrix

`python -m hub.cli doctor` verifies **42 capabilities** with transparent 7-state `AvailabilityReason` reporting:

| Category | Capabilities (42 Total) |
|---|---|
| **Python-Native & BYOK Passive/Discovery Collectors (26)** | `dns_lookup` (DoH+socket), `http_headers`, `tls_cert`, `crtsh_lookup`, `asn_bgp_lookup`, `favicon_hash`, `media_forensics`, `photon_crawler`, `github_osint`, `gravatar_lookup`, `pgp_keyserver`, `rdap_lookup`, `wayback_cdx`, `darkweb_ahmia`, `doc_metadata` (PDF/OOXML <=25 MiB), `repo_secrets` (masked+hashed), `cve_enrich` (NVD+EPSS+KEV), `reverse_image_search` (consent-gated BYOK) + 8 keyed API tools (`virustotal_lookup`, `shodan_lookup`, `censys_lookup`, `hunter_lookup`, `urlscan_lookup`, `greynoise_lookup`, `abuseipdb_lookup`, `otx_lookup`) |
| **Passive / Direct-Probe Discovery Wrappers (10)** | `theharvester`, `amass` (passive), `subfinder`, `subdomain_takeover`, `cloud_buckets` (direct probe), `maigret`, `holehe`, `phoneinfoga`, `ghunt`, `h8mail` |
| **Authorized Active Recon & Vuln Scanners (5)** | `nmap`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`, `hashcat` *(offline hash-audit exempted from host allowlist; explicit auth required)* |
| **Intrusive Policy Blocked (1)** | `hydra` *(`INTRUSIVE_BLOCKED` — never auto-spawns)* |

> **36 PASSIVE + 5 ACTIVE_RECON + 1 INTRUSIVE_BLOCKED = 42 Total.** (Consultancies running `core`/`recon`/`ee` containers exclude NPSL/GPL/AGPL tools and supply them BYO-host locally or use opt-in `Dockerfile.community-oss`.)

---

## Documentation & Release Hygiene

- [Architecture Overview](docs/ARCHITECTURE.md) · [MCP Integration Guide](docs/MCP_USAGE.md) · [Live-Fire Friction Log](docs/live_fire_friction_log.md)
- [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
- [Agent Operating Rules](AGENTS.md) · Project Metadata ([pyproject.toml](pyproject.toml))
