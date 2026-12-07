<div align="center">

# AI OSINT Hub

**Autonomous, Evidence-Backed OSINT & Authorized Red-Team Workbench & Knowledge Graph**

[![CI](https://github.com/hamidaliyev091/ai_osint_hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hamidaliyev091/ai_osint_hub/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hamidaliyev091/ai_osint_hub?color=2563eb)](https://github.com/hamidaliyev091/ai_osint_hub/releases)
[![Python](https://img.shields.io/badge/python-3.10%2B-0f766e)](pyproject.toml)
[![Tools](https://img.shields.io/badge/collectors-36%20hardened%20tools-334155)](#36-tool-capability-matrix)
[![AI Mode](https://img.shields.io/badge/AI%20default-zero--LLM%20deterministic-16a34a)](#optional-ai--visual-correlation)

*Entity-Resolved Knowledge Graph (SQLite/WAL) · 3 Operator Profiles (`PASSIVE` / `STANDARD` / `DEEP`) · First-Class Photo Seeds & Consent-Gated Reverse-Image Search · 36 Hardened Collectors · CLI, Modular FastAPI Workbench & MCP App*

</div>

---

## Why AI OSINT Hub?

Most OSINT and recon scripts dump disconnected JSON blobs and break silently on real targets. **AI OSINT Hub v2.2.0** unifies deterministic intelligence collection, authorized Red Team reconnaissance/vulnerability scanning, first-class visual forensics, and optional AI synthesis inside an auditable Knowledge Graph:

- **Epistemic Rigor (`hub/models.py`, `hub/erkg/`)**: Every non-hypothesis claim cites at least one immutable `EvidenceArtifact` (SHA-256 raw hash) with closed 6-state status (`CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, `COLLECTION_FAILURE`). Seed intake never inflates independent collector corroboration.
- **Explicit Operational Profiles (`PASSIVE` / `STANDARD` / `DEEP`)**:
  - `PASSIVE`: Strictly zero-target-touch sources (`touches_target=False`).
  - `STANDARD` *(default)*: Passive sources plus SSRF-guarded direct HTTP/TLS/crawl probes; active recon opt-in via `--allow-active-recon`.
  - `DEEP`: Activates all authorized reconnaissance & vulnerability capabilities (`subfinder`, `nmap`, `gobuster`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) inside explicit scope while honoring deny rules and keeping unrequested credential brute-force blocked.
- **First-Class Image Intake & BYOK Reverse-Image Search (`--image`, `hub/tools/visual_harvester.py`, `hub/tools/reverse_image.py`)**: Seed or upload PNG/JPEG/WebP photos to extract sanitized EXIF/GPS, run sandboxed OCR, correlate perceptual hashes (`pHash`/`dHash`) + optional CLIP cosine embeddings, and trigger explicit-consent, EXIF-stripped BYOK reverse-image search (`serpapi`, `tineye`).
- **Neutral Multi-Clue Intake (`hub/intake.py`, `hub/extractors.py`)**: Worldwide phone normalization (`--default-region` opt-in), boundary-safe person/handle extraction, and bounded transliterated hypotheses.
- **Production Security & Workbench Parity (`hub/api/`, `hub/bundle.py`)**: Host/Origin CSRF checks, optional `AI_OSINT_HUB_API_TOKEN` Bearer auth, loopback-first server binding, HTML dossier CSP headers, 4 themes, and export-only `.osintcase.zip --redact-pii` (scrubbing `PERSON`/GPS/`EMAIL`/`PHONE`/secrets and omitting raw media unless `--keep-stripped-media` is given).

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

### 2. Docker (Non-Root Container, `UID 10001`)

```bash
docker compose --profile core up --build
# Open http://127.0.0.1:8000 (set AI_OSINT_HUB_API_TOKEN in env before exposing non-loopback)
```

### 3. CLI & MCP Parity

```bash
python -m hub.cli doctor --no-smoke          # 36-tool inventory check
python -m hub.cli investigate "example.com" --profile deep --allow-domain example.com --report html --out dossier.html
python -m hub.cli investigate --image badge.png --default-region US --report md
python -m hub.cli export case_demo_aurora --redact-pii --keep-stripped-media --out aurora.osintcase.zip
python -m hub.cli mcp-config --client antigravity
```

---

## System Architecture

```mermaid
flowchart LR
    Intake["Text, Structured & --image Seeds"] --> Engine["Autonomous Pivot Engine"]
    Engine -->|Profile & Scope Gate| Runtime["Hardened 36-Tool Runtime"]
    Runtime --> Parsers["Deterministic Parsers"]
    Runtime -->|SSRF-Safe fetch_safe| Visuals["Visual Harvester + pHash/CLIP"]
    Parsers --> ERKG["ERKG Resolution & Person Merge"]
    Visuals --> ERKG
    ERKG --> Store[("SQLite WAL + media/")]
    Store --> Service["Shared Service Layer (`hub/service.py`)"]
    Service --> CLI["CLI (`hub/cli.py`)"]
    Service --> Web["Modular FastAPI (`hub/api/`) + Workbench"]
    Service --> MCP["Stdio MCP + App (`hub/mcp_server.py`)"]
    Store -.->|"Opt-In & Quarantined"| AI["AI Mode: Off | ONNX | Ollama | Cloud"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for deep technical details on operational profiles, ERKG confidence rules, bundle verification, and graph analytics.

---

## Security & Epistemic Model

Security controls live in code rather than prompt text ([SECURITY.md](SECURITY.md)):

- **Zero-Shell Subprocess Runtime (`hub/tools/runtime.py`)**: All binaries run via `create_subprocess_exec(*argv)` (`shell=False`, `stdin=DEVNULL`) with scrubbed environment variables and process-tree kill on timeout.
- **Code-Enforced Scope & Profiles (`hub/security/policy.py`)**: `PASSIVE` excludes all `touches_target=True` probes; `STANDARD` keeps active recon opt-in; `DEEP` authorizes active recon/vuln scans inside `allow_domains`/`allow_ips`; `INTRUSIVE_BLOCKED` capabilities (`hydra`) never auto-spawn.
- **Web API Hardening (`hub/api/deps.py`, `hub/cli.py`)**: Non-loopback `serve`/`web` requires `AI_OSINT_HUB_API_TOKEN` (Bearer `hmac.compare_digest`) or `--unsafe-no-auth`; cross-origin mutating requests are rejected (`403` CSRF); `POST /api/doctor` blocks `provision=true` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`; streaming upload caps enforce 5 MB image and 50 MB/75 MB bundle limits.
- **SSRF, XSS & Bundle Hardening (`hub/tools/builtin/_http.py`, `hub/reporting.py`, `hub/bundle.py`)**: Per-hop DNS/IP validation (`assert_safe_host`) blocks loopback/private/link-local targets including across redirects; AI base URLs forbid internal hosts for cloud keys; DOM UIs and standalone HTML dossiers emit strict CSP and zero `innerHTML`/`backdrop-filter`.

---

## Optional AI & Visual Correlation

| Mode | Dependency | What It Does |
|---|---|---|
| **Off (Default)** | None | 100% deterministic OSINT/recon engine, EXIF/OCR, `pHash`/`dHash` clustering |
| **Built-in Local AI** | `.[local-ai]` (`fastembed` ONNX) | Offline semantic embeddings + CLIP cosine visual similarity leads |
| **Local Ollama / LM Studio** | Local daemon (`gemma4`, `qwen2.5vl`) | Quarantined case reflection, entity extraction, contradiction synthesis |
| **Cloud BYOK** | API key (`Gemini` / `DeepSeek` / OpenAI-compat) | Remote synthesis with automatic secret redaction & `<untrusted_*>` quarantine |

---

## 36-Tool Capability Matrix

`python -m hub.cli doctor` verifies **36 capabilities** with transparent 7-state `AvailabilityReason` reporting:

| Category | Capabilities (36 Total) |
|---|---|
| **Python-Native & BYOK Passive Collectors (17)** | `dns_lookup` (DoH+socket), `http_headers`, `tls_cert`, `crtsh_lookup`, `asn_bgp_lookup`, `favicon_hash`, `media_forensics`, `photon_crawler`, `github_osint`, `gravatar_lookup`, `pgp_keyserver`, `rdap_lookup`, `wayback_cdx`, `darkweb_ahmia`, `snscrape`, `reverse_image_search` (consent-gated BYOK) + 4 keyed API tools (`virustotal_lookup`, `shodan_lookup`, `censys_lookup`, `hunter_lookup`) -> **20 passive native/API** |
| **Managed Passive OSINT & Subdomain CLIs (9)** | `theharvester`, `amass` (passive), `subfinder`, `sherlock`, `maigret`, `holehe`, `phoneinfoga`, `ghunt`, `h8mail` |
| **Authorized Active Recon & Vuln Scanners (6)** | `nmap`, `gobuster`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`, `hashcat` *(offline hash-audit exempted from host allowlist; explicit auth required)* |
| **Intrusive Policy Blocked (1)** | `hydra` *(`INTRUSIVE_BLOCKED` — never auto-spawns)* |

> **29 PASSIVE + 6 ACTIVE_RECON + 1 INTRUSIVE_BLOCKED = 36 Total.**

---

## Documentation & Release Hygiene

- [Architecture Overview](docs/ARCHITECTURE.md) · [MCP Integration Guide](docs/MCP_USAGE.md)
- [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
- [Agent Operating Rules](AGENTS.md) · Project Metadata ([pyproject.toml](pyproject.toml))
