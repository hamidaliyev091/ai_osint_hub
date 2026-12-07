# Security Policy & Threat Model

AI OSINT Hub is an autonomous OSINT and authorized reconnaissance engine designed around strict defensive platform security and auditable operational boundaries. External OSINT payloads, web pages, images, and imported case bundles are treated as **untrusted, potentially adversarial input**.

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `2.2.x` | Yes | Current release (36 tools, `PASSIVE`/`STANDARD`/`DEEP` profiles, photo seeds & consent-gated BYOK reverse-image search, modular `hub/api/`, CSRF/Bearer/non-loopback guards, CSP dossiers) |
| `2.1.x` | Security fixes only | Prior v2.1 release |
| `< 2.0.0` | No | Legacy `hub.orchestrate` JSON-file orchestrator (deprecated compatibility shim) |

---

## Core Security Guarantees

### 1. Zero-Shell Subprocess Execution & Isolation (`hub/tools/runtime.py`, `hub/tools/locator.py`)

- Every external binary executes via `asyncio.create_subprocess_exec(*argv)` (`shell=False`) with `stdin=subprocess.DEVNULL`. Shell interpolation (`sh -c`, `cmd /c`, `bash -lc`) and `.cmd`/`.bat`/`.ps1` wrappers are rejected.
- Child processes receive minimal allowlisted environment variables and isolated scratch/toolhome directories (`$AI_OSINT_HUB_HOME/toolhome/<tool>`). Subprocess OCR invocations scrub environment variables.
- Timeouts enforce process-tree termination (`os.killpg` on POSIX, `taskkill /F /T` on Windows).
- Provisioning tarball extraction enforces path traversal guards (`is_relative_to`) and WSL provisioning executes `apt-get` shell-free via `--exec`.

### 2. Code-Enforced Scope, Operational Profiles & SSRF (`hub/security/policy.py`, `hub/tools/builtin/_http.py`, `hub/ai/providers.py`)

- **Explicit Profiles (`PASSIVE`, `STANDARD`, `DEEP`):** `PASSIVE` blocks all `touches_target=True` probes; `STANDARD` runs passive + safe direct HTTP/TLS probes while requiring `allow_active_recon=True` for active recon; `DEEP` enables authorized active recon & vulnerability scanning (`nmap`, `gobuster`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) inside explicit scope while honoring `deny_domains`, `deny_entities`, and `deny_urls`. Offline `CREDENTIAL_AUDIT` (`hashcat`) requires `authorization_required` opt-in rather than domain allowlists.
- **`INTRUSIVE_BLOCKED` (`hydra`):** Never spawns unless explicitly enabled; surfaced honestly via 7-state `AvailabilityReason.POLICY_BLOCKED`.
- **Per-Hop SSRF & Redirect Validation:** `fetch_safe` validates resolved DNS IPs on initial connect and across every manual HTTP redirect hop (`follow_redirects=False`), blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local / cloud metadata (`169.254.169.254`), non-HTTP(S) schemes, and DNS failures. Cloud AI endpoints carrying API keys also enforce SSRF host validation.

### 3. Indirect Prompt-Injection & Visual Privacy (`hub/security/quarantine.py`, `hub/tools/visual_harvester.py`, `hub/tools/reverse_image.py`)

- External OSINT strings pass `sanitize_untrusted` + `<untrusted_osint_data>…</untrusted_osint_data>`; images, EXIF, XMP, IPTC, and OCR text pass `sanitize_visual_text` + `<untrusted_visual_data>…</untrusted_visual_data>`.
- Uploaded/seed photos are **never** automatically sent externally. BYOK reverse-image search (`serpapi`, `tineye`) requires per-image `allow_external_upload=True`, strips all EXIF/XMP/IPTC/GPS metadata via Pillow before transmission, and blocks biometric facial-recognition providers.

### 4. Web Workbench Authentication, CSRF & Media Safety (`hub/api/deps.py`, `hub/cli.py`, `hub/reporting.py`)

- Non-loopback web binding (`cli serve`/`web --host <non-loopback>`) is refused unless `AI_OSINT_HUB_API_TOKEN` is set or `--unsafe-no-auth` is explicitly passed. `/healthz` stays unauthenticated for container liveness checks without exposing data.
- `install_security_middleware` enforces Host/Origin CSRF checks (`403` on mismatched `Origin` for mutating `/api/*`), constant-time Bearer token validation (`hmac.compare_digest`), strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and streaming upload byte caps (`5 MB` images / `50 MB` zip). `POST /api/doctor` with `provision=true` is disabled unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
- UIs and HTML dossiers use zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`, enforce `http:`/`https:`/`mailto:` link allowlists, and emit standalone HTML CSP headers (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`).

### 5. Secret Vault, Redaction & Portable Case Bundles (`hub/credentials.py`, `hub/bundle.py`)

- Credentials live in `$AI_OSINT_HUB_HOME/credentials.json` (`0600`) and are scrubbed via `hub/security/redaction.py` without clearing unrelated `ai_*` secrets. Never harvested from `~/.dsh/.credentials.yaml`, `~/.claude/`, or `~/.codex/`.
- `.osintcase.zip` exports with `redact_pii=True` operate only on a temporary SQLite copy (`VACUUM`), scrub `PERSON`, GPS `LOCATION`, `EMAIL`, `PHONE`, secrets, and titles, and omit raw `media/` files unless `keep_stripped_media=True` (Pillow metadata stripping). Imports enforce Zip-Slip, symlink, ratio, SHA-256, `PRAGMA trusted_schema = OFF`, and Pillow validation on `media/*`.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability`) with affected file(s), minimal reproduction steps, and impact details.
