# Third-Party Licenses & Container Binary Governance

AI OSINT Hub follows a strict **Zero-Copyleft Commercial Distribution** boundary.
Open-source Python core dependencies and permissive reconnaissance binaries are
kept cleanly isolated from copyleft or restricted-license external tools.

---

## 1. Python Core & Optional EE Dependencies (`core` & `ee` images)

| Package | License | Scope |
|---|---|---|
| `pydantic`, `httpx`, `socksio`, `fastapi`, `uvicorn` | MIT / BSD | Core runtime & API |
| `mcp`, `pyyaml`, `publicsuffix2`, `python-multipart` | MIT | MCP server, rules, web forms |
| `cryptography`, `Pillow`, `pypdf` | Apache-2.0 / BSD / HPND | Signing, image forensics, PDF parsing |
| `reportlab`, `python-docx` | BSD-3-Clause / MIT | Optional `[ee]` PDF/DOCX deliverables |
| `cytoscape.min.js` (`hub/static/vendor/`) | MIT | Interactive ERKG Workbench visualization |

---

## 2. Permissive Reconnaissance Binaries (`Dockerfile` `--target recon`)

Only permissive or dual-permissive external binaries (pinned & SHA-256 verified)
are bundled into the `recon` and `ee` commercial Docker targets:

| Binary | Upstream License | Notes |
|---|---|---|
| `subfinder` | MIT | Passive subdomain enumeration (ProjectDiscovery) |
| `nuclei` | MIT | Template vulnerability scanner (ProjectDiscovery) |
| `ffuf` | MIT | Web path discovery |
| `amass` | Apache-2.0 | Passive/active attack-surface mapping |
| `gitleaks` | MIT | Secret scanning for local repositories |
| `maigret` | MIT | Username lookup |
| `h8mail` | BSD-3-Clause | Breach/email lookup |
| `tesseract-ocr` | Apache-2.0 | Local sandboxed image OCR |

---

## 3. Excluded Copyleft / NPSL Tools (`BYO Host` or `Dockerfile.community-oss`)

The following external tools carry GPL, AGPL, or Nmap Public Source License
(NPSL) terms and are **strictly excluded** from `core`, `recon`, and `ee` images:

| Binary | Upstream License | How to Use |
|---|---|---|
| `nmap` | NPSL (non-permissive) | Operator-supplied BYO host binary (local `ai-osint-hub`) or opt-in `Dockerfile.community-oss` |
| `whatweb` | GPL-2.0 | Operator-supplied BYO host binary or opt-in `Dockerfile.community-oss` |
| `theHarvester` | GPL-2.0 | Operator-supplied BYO host binary or opt-in `Dockerfile.community-oss` |
| `holehe` | GPL-3.0 | Operator-supplied BYO host binary or opt-in `Dockerfile.community-oss` |
| `ghunt` | GPL-3.0 | Operator-supplied BYO host binary or opt-in `Dockerfile.community-oss` |
| `hydra` | AGPL-3.0 | Operator-supplied BYO host binary or opt-in `Dockerfile.community-oss` |

---

## 4. Optional Heavy / OpenCL Permissive Tooling (`MIT`)

| Binary | Upstream License | Notes |
|---|---|---|
| `hashcat` | **MIT** | Kept out of lean `core`/`recon`/`ee` images strictly for OpenCL runtime & image-size separation (not copyleft/NPSL); available via BYO-host or `Dockerfile.community-oss`. |

Notice: Because `hub/tools/runtime.py` executes external tools as local OS
subprocesses (no cross-container daemon RPC in v3.0-alpha), operators running in
`core`/`recon`/`ee` containers rely on built-in Python collectors + permissive
`recon` binaries; consultancies requiring `nmap`/`whatweb` run local host installs
with their own BYO binaries or opt into the non-commercial `Dockerfile.community-oss`
community image under its upstream GPL/NPSL terms.
