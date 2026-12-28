# Security Policy & Threat Model

AI OSINT Hub is an autonomous OSINT and authorized reconnaissance engine designed around strict defensive platform security and auditable operational boundaries. External OSINT payloads, web pages, images, and imported case bundles are treated as **untrusted, potentially adversarial input**.

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `3.0.x` (development build `3.0.0a5.dev0`) | Yes | Supported Open-Core series (`Apache-2.0` core + commercial `ee/`, 42 tools, signed Ed25519 RoE, ProofPack v3, AES-256-GCM v2 envelope vault, `_PinnedIPBackend`, exact Host allowlist, pinned EE vendor key, strict hostname scope, byte-level import replay check, zero-copyleft containers) |
| `2.2.x` | Security fixes only | Prior v2.2 release (36 tools) |
| `2.1.x` | No | Prior v2.1 release |
| `< 2.0.0` | No | Legacy `hub.orchestrate` JSON-file orchestrator (removed compatibility shim) |

---

## Core Security Guarantees

### 1. Zero-Shell Subprocess Execution & Isolation (`hub/tools/runtime.py`, `hub/tools/locator.py`)

- Every external binary executes via `asyncio.create_subprocess_exec(*argv)` (`shell=False`) with `stdin=subprocess.DEVNULL`. Shell interpolation (`sh -c`, `cmd /c`, `bash -lc`) and `.cmd`/`.bat`/`.ps1` wrappers are rejected.
- Child processes receive minimal allowlisted environment variables and isolated scratch/toolhome directories (`$AI_OSINT_HUB_HOME/toolhome/<tool>`). Subprocess OCR invocations scrub environment variables.
- Timeouts enforce process-tree termination (`os.killpg` on POSIX, `taskkill /F /T` on Windows).
- Provisioning tarball extraction enforces path traversal guards (`is_relative_to`) and WSL provisioning executes `apt-get` shell-free via `--exec`.

### 2. Code-Enforced Scope, Signed RoE, Profiles & SSRF (`hub/security/{policy,roe}.py`, `hub/tools/builtin/_http.py`, `hub/ai/providers.py`)

- **Explicit Profiles & Scope Boundaries (`PASSIVE`, `STANDARD`, `DEEP`):** `PASSIVE` blocks all `touches_target=True` probes (allowing offline local `doc_metadata` inspection); `STANDARD` runs passive + safe direct HTTP/TLS probes while requiring `allow_active_recon=True` for active recon; `DEEP` enables authorized active recon & vulnerability scanning (`nmap`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) only when an explicit scope boundary (`allow_domains`, `allow_ips`, `allow_cidrs`, or active signed RoE) is present (`ACTIVE_SCOPE_BOUNDARY_REQUIRED`) and blocks third-party platform hosts (`THIRD_PARTY_PLATFORM_HOSTS`) unless explicitly allowlisted. Signed Ed25519 RoE verification enforces server-pinned `AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` (never widened by REST/MCP callers) and logs digest-only PII-safe hash-chain entries pre-spawn. Offline `CREDENTIAL_AUDIT` (`hashcat`) requires `authorization_required` opt-in rather than domain allowlists.
- **`INTRUSIVE_BLOCKED` (`hydra`):** Never spawns unless explicitly enabled; surfaced honestly via 7-state `AvailabilityReason.POLICY_BLOCKED`.
- **Per-Hop IP Pinning, Proxy Hardening & SSRF Validation:** `fetch_safe` validates resolved DNS IPs via pre-connect `_PinnedIPBackend` pinning (IPv4-first failover) and manual redirect hop checks (`follow_redirects=False`), enforces zero local DNS leaks under `socks5h://` (`_assert_safe_host_offline`), scrubs proxy credentials (`scrub_proxy_credentials`), disables implicit env proxy inheritance (`trust_env=False`), and blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local / cloud metadata (`169.254.169.254`), and non-HTTP(S) schemes. `doc_metadata` enforces `MAX_DOC_UNCOMPRESSED_BYTES = 25 MiB` + XXE guards, and `repo_secrets` masks tokens pre-persistence. Cloud AI endpoints carrying API keys also enforce SSRF host validation.

### 3. Indirect Prompt-Injection & Visual Privacy (`hub/security/quarantine.py`, `hub/tools/visual_harvester.py`, `hub/tools/reverse_image.py`)

- External OSINT strings pass `sanitize_untrusted` + `<untrusted_osint_data>…</untrusted_osint_data>`; images, EXIF, XMP, IPTC, and OCR text pass `sanitize_visual_text` + `<untrusted_visual_data>…</untrusted_visual_data>`.
- Uploaded/seed photos are **never** automatically sent externally. BYOK reverse-image search (`serpapi`, `tineye`) requires per-image `allow_external_upload=True`, strips all EXIF/XMP/IPTC/GPS metadata via Pillow before transmission, and blocks biometric facial-recognition providers.

### 4. Web Workbench Authentication, CSRF & Media Safety (`hub/api/deps.py`, `hub/cli.py`, `hub/reporting.py`)

- Non-loopback web binding (`cli serve`/`web --host <non-loopback>`) is refused unless `AI_OSINT_HUB_API_TOKEN` is set or `--unsafe-no-auth` is explicitly passed; the Workbench prompts with an interactive Bearer token unlock modal (`sessionStorage`) on `401`. `/healthz` stays unauthenticated for container liveness checks without exposing data.
- The web app accepts `localhost`, `127.0.0.1` and `[::1]` by default. To serve a documented deployment through another hostname, set `AI_OSINT_HUB_ALLOWED_HOSTS` to a comma-separated list of exact hostnames or IP literals without ports. The check covers every HTTP route, including `/healthz`. Health probes must send an allowed Host. Configure authentication and origin checks independently for the deployment.
- `install_security_middleware` enforces Host/Origin CSRF checks (`403` on mismatched `Origin` for mutating `/api/*`), constant-time Bearer token validation (`hmac.compare_digest`), strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and streaming upload byte caps (`5 MB` images / `50 MB` zip). `POST /api/doctor` with `provision=true` is disabled unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
- UIs and HTML dossiers use zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`, enforce `http:`/`https:`/`mailto:` link allowlists, and emit standalone HTML CSP headers (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`).

### 5. AES-256-GCM v2 Envelope Vault, Redaction & ProofPack v3 Bundles (`hub/security/vault.py`, `hub/credentials.py`, `hub/bundle.py`)

- Credentials live encrypted at rest via AES-256-GCM v2 envelope encryption (`hub/security/vault.py`, `0600` `$AI_OSINT_HUB_HOME/credentials.json` + `vault.key` or `AI_OSINT_HUB_VAULT_KEY`; legacy v1 plaintext JSON vaults remain readable unless `AI_OSINT_HUB_REQUIRE_ENCRYPTED_VAULT=1` and auto-upgrade on next write) and are scrubbed via `hub/security/redaction.py` without clearing unrelated `ai_*` secrets. Never harvested from `~/.dsh/.credentials.yaml`, `~/.claude/`, or `~/.codex/`.
- ProofPack v3 (`.osintcase.zip` with Ed25519 `manifest.sig`, backward-compatible `BUNDLE_FORMAT_VERSION = "2.0.0"`) exports with `redact_pii=True` operate only on a temporary SQLite copy (`VACUUM`), scrub `PERSON`, GPS `LOCATION`, `EMAIL`, `PHONE`, secrets, and titles, and omit raw `media/` files unless `keep_stripped_media=True` (Pillow metadata stripping). Imports enforce Zip-Slip, symlink, ratio, SHA-256, `PRAGMA trusted_schema = OFF`, Pillow validation on `media/*`, and fail-closed `chain_valid=False` on early validation errors.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability`) with affected file(s), minimal reproduction steps, and impact details.
