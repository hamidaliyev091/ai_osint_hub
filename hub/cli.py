"""Command-line interface — ``python -m hub.cli`` (Spec 5).

Five operations with full parity to the MCP server:
    tools        live health check of installed binaries / python collectors
    investigate  autonomous investigation loop with explicit budgets
    step         execute exactly one hypothesis/pivot cycle
    graph        query entities, claims, contradictions, hypotheses, provenance
    report       evidence-cited Markdown or JSON dossier

All output is JSON when ``--json`` is passed, so the CLI is scriptable.
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any, Optional

from hub import __version__ as HUB_VERSION
from hub.bundle import BUNDLE_EXTENSION
from hub.service import InvestigationService

CLI_VERSION = HUB_VERSION


def _configure_stdio() -> None:
    """Make Windows consoles tolerate the arbitrary Unicode found in OSINT data."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def _is_error(payload: dict[str, Any]) -> bool:
    return payload.get("status") == "error"


def _print_actions(actions: list[dict[str, Any]], limit: int = 8) -> None:
    if not actions:
        print("  (no candidate pivots above the configured threshold)")
        return
    print(f"  {'action':10} {'tool':18} {'score':>7}  rationale")
    for action in actions[:limit]:
        score = action.get("score")
        score_text = f"{score:.4f}" if isinstance(score, (int, float)) else "n/a"
        print(f"  {action['action_id']:10} {str(action['tool']):18} {score_text:>7}  "
              f"{str(action.get('rationale', ''))[:100]}")


# ════════════════════════════════════════════════════════════════════════
# Command handlers
# ════════════════════════════════════════════════════════════════════════

def cmd_tools(service: InvestigationService, args) -> int:
    result = service.tools(refresh=args.refresh)
    if args.json:
        _print_json(result)
        return 0
    marker = "✅" if result["available"] == result["total"] else "⚠️"
    print(f"{marker} AI OSINT Hub — capability health: "
          f"{result['available']}/{result['total']} AVAILABLE · "
          f"auth-ready {result.get('auth_ready', result['available'])}/{result['total']}")
    print()
    print(result["table"])
    print()
    if result["missing_tools"]:
        print("❌ Missing (reported, never mocked): "
              + ", ".join(result["missing_tools"]))
        print("Run `python -m hub.cli doctor --provision` to install them.")
    else:
        print("✅ All declared capabilities are AVAILABLE and executable.")
    auth_blocked = result.get("auth_blocked_tools") or []
    if auth_blocked:
        print("🔑 Auth not configured (skipped by pivot planner): "
              + ", ".join(auth_blocked))
        print("   Configure with the Web UI API Keys drawer or "
              "`python -m hub.cli auth set <provider> <value>`.")
    return 0


def cmd_doctor(service: InvestigationService, args) -> int:
    """Verify (and optionally provision) the complete toolchain."""
    from hub.toolchain.doctor import format_doctor_report, run_doctor

    smoke = not getattr(args, "no_smoke", False)
    params = inspect.signature(run_doctor).parameters
    if "smoke" in params:
        result = run_doctor(provision=args.provision, smoke=smoke)
    else:
        result = run_doctor(provision=args.provision)
    if args.json:
        _print_json(result)
    else:
        print(format_doctor_report(result))
    if not smoke:
        return 0
    return 0 if result["available"] == result["total"] else 1


def cmd_auth(service: InvestigationService, args) -> int:
    """Credential status / update (never prints or accepts raw secrets in output)."""
    if args.auth_action == "status":
        payload = service.credentials()
        if args.json:
            _print_json(payload)
            return 0
        summary = payload["summary"]
        print(f"🔑 API credentials — {summary['configured']}/{summary['total']} "
              f"providers configured · vault: {payload['vault_path']}")
        print()
        print("| Provider | Status | Configured | Masked preview |")
        print("|----------|--------|------------|----------------|")
        for provider, info in payload["providers"].items():
            previews = ", ".join(
                f"{field['label']}: {field['masked'] or '—'}"
                for field in info["fields"].values()
            )
            print(f"| {provider} | {info['auth_status']} | "
                  f"{'✅' if info['configured'] else '—'} | {previews} |")
        print()
        print("Set keys with: python -m hub.cli auth set <provider> <value>")
        print("Censys: auth set censys <api_id> --censys-secret <api_secret>")
        return 0

    if args.auth_action == "delete":
        payload = service.delete_credential(args.provider)
        if args.json:
            _print_json(payload)
            return 1 if _is_error(payload) else 0
        if _is_error(payload):
            print("ERROR: " + "; ".join(payload.get("errors", ["unknown error"])), file=sys.stderr)
            return 1
        print(f"✅ Deleted credential for {payload.get('provider')} (was_present={payload.get('deleted')}).")
        return 0

    if args.auth_action == "test":
        payload = service.test_credential(args.provider)
        if args.json:
            _print_json(payload)
            return 0 if payload.get("ok") else 1
        if _is_error(payload):
            print("ERROR: " + "; ".join(payload.get("errors", ["unknown error"])), file=sys.stderr)
            return 1
        marker = "✅" if payload.get("ok") else "❌"
        print(f"{marker} {payload.get('provider')}: {payload.get('detail')}")
        return 0 if payload.get("ok") else 1

    provider = args.provider
    value = args.value
    data: dict[str, str] = {}
    if provider == "github":
        data["github_token"] = value
    elif provider == "virustotal":
        data["virustotal_api_key"] = value
    elif provider == "shodan":
        data["shodan_api_key"] = value
    elif provider == "hunter":
        data["hunter_api_key"] = value
    elif provider == "serpapi":
        data["serpapi_api_key"] = value
    elif provider == "tineye":
        data["tineye_api_key"] = value
    elif provider == "censys":
        data["censys_api_id"] = value
        if args.censys_secret:
            data["censys_api_secret"] = args.censys_secret
        if args.censys_token:
            data["censys_token"] = args.censys_token
    payload = service.set_credentials(data)
    if args.json:
        _print_json(payload)
    else:
        label = provider
        info = payload["providers"].get(label, {})
        print(f"✅ Saved {label} credential "
              f"({info.get('auth_status', 'CONFIGURED')}); masked previews only.")
        print(f"   Vault: {service.credentials()['vault_path']}")
        print("   TheHarvester api-keys.yaml synced; tool auth statuses refreshed.")
    return 0


def _parse_structured_seeds(args) -> Optional[dict[str, Any]]:
    """Build the structured seed dict from CLI flags (Phase 8 multi-clue intake)."""
    data: dict[str, Any] = {}
    if getattr(args, "name", None):
        data["name"] = args.name
    if getattr(args, "org", None):
        data["organizations"] = [args.org]
    if getattr(args, "location", None):
        data["locations"] = [args.location]
    for attribute, key in (("username", "usernames"), ("email", "emails"),
                           ("domain", "domains"), ("phone", "phones"),
                           ("url", "urls"), ("ip", "ips")):
        values = getattr(args, attribute, None)
        if values:
            data[key] = list(values)
    return data or None


def cmd_investigate(service: InvestigationService, args) -> int:
    seed_images: Optional[list[Path]] = None
    image_args = getattr(args, "image", None)
    if image_args:
        validated: list[Path] = []
        for raw_img in image_args:
            img_path = Path(raw_img).expanduser()
            if not img_path.is_file():
                err = {"status": "error", "errors": [f"seed image not found: {img_path}"]}
                if args.json:
                    _print_json(err)
                else:
                    print(f"ERROR: seed image not found: {img_path}", file=sys.stderr)
                return 1
            validated.append(img_path)
        seed_images = validated
    result = service.investigate(
        args.raw_input,
        max_iterations=args.max_iterations,
        max_tool_calls=args.max_tool_calls,
        wall_clock_timeout_sec=args.timeout_sec,
        min_pivot_threshold=args.min_pivot_threshold,
        max_concurrent_tools=args.max_concurrent,
        target_id=args.target_id,
        scope=_parse_scope(args),
        profile=getattr(args, "profile", None),
        default_region=getattr(args, "default_region", None),
        reflection=not args.no_reflection,
        include_report=bool(args.report),
        report_format=args.report or "md",
        out_path=args.out,
        structured_seeds=_parse_structured_seeds(args),
        seed_images=seed_images,
    )
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    stats = result.get("stats", {})
    print(f"Investigation {result['target_id']} -> {result['status']} "
          f"({result['stop_reason']})")
    print(f"  iterations: {result.get('iterations')}   tool calls: {result.get('tool_calls')}")
    print(f"  entities: {stats.get('entities')}   claims: {stats.get('claims')}   "
          f"artifacts: {stats.get('artifacts')}   "
          f"contradictions: {stats.get('contradictions')}")
    print(f"  state: {result.get('state_path')}")
    objectives = result.get("objectives") or []
    if objectives:
        print("  objectives:")
        for objective in objectives:
            mark = "x" if objective.get("achieved") else " "
            print(f"    [{mark}] {objective.get('description')} — {objective.get('status')}")
    actions = result.get("candidate_actions") or result.get("next_pivots") or []
    if actions:
        print("  next candidate pivots:")
        if actions and "action_id" in actions[0]:
            _print_actions(actions)
        else:
            _print_actions([
                {"action_id": pivot.get("pivot_id", "?"), "tool": pivot.get("tool_id"),
                 "score": pivot.get("score"), "rationale": pivot.get("rationale", "")}
                for pivot in actions
            ])
    if args.report and result.get("report"):
        print()
        print(result["report"]["content"])
        if result["report"].get("path"):
            print(f"\nReport written to {result['report']['path']}")
    return 0


def cmd_step(service: InvestigationService, args) -> int:
    result = service.step(args.target_id, pivot_id=args.action)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    execution = result.get("execution") or {}
    print(f"Step {result.get('iteration')} on {result['target_id']}: "
          f"{result.get('stop_reason')}")
    if result.get("action"):
        action = result["action"]
        print(f"  pivot: {action.get('pivot_id')}  tool: {action.get('tool_id')}  "
              f"entity: {action.get('entity_id')}")
        print(f"  params: {json.dumps(action.get('params', {}), ensure_ascii=False)}")
    print(f"  result: {execution.get('status')}  "
          f"error_code: {execution.get('error_code')}  "
          f"new entities: {len(result.get('record', {}).get('new_entity_ids', []))}  "
          f"new claims: {result.get('record', {}).get('new_claims')}")
    if result.get("error"):
        print(f"  note: {result['error']}")
    actions = [
        {"action_id": pivot.get("pivot_id"), "tool": pivot.get("tool_id"),
         "score": pivot.get("score"), "rationale": pivot.get("rationale", "")}
        for pivot in result.get("next_pivots", [])
    ]
    if actions:
        print("  next candidate pivots:")
        _print_actions(actions)
    else:
        print("  no next pivots (investigation halted)")
    return 0


def cmd_graph(service: InvestigationService, args) -> int:
    result = service.graph(args.target_id, view=args.view)
    if args.json or args.view not in ("summary",):
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    investigation = result["investigation"]
    graph = result["graph_summary"]
    print(f"Investigation {result['target_id']} [{investigation['status']}]")
    print(f"  stop_reason: {investigation.get('stop_reason')}")
    print(f"  nodes: {graph.get('total_nodes')}   edges: {graph.get('total_edges')}")
    print(f"  entity types: {json.dumps(graph.get('entity_types', {}), sort_keys=True)}")
    print(f"  claim statuses: {json.dumps(graph.get('claim_statuses', {}), sort_keys=True)}")
    print(f"  contradictions: {graph.get('contradictions')}")
    print("Use --view entities|claims|contradictions|hypotheses|ledger|provenance|json "
          "for detail.")
    return 0


def cmd_report(service: InvestigationService, args) -> int:
    out_path = args.out
    fmt = str(getattr(args, "format", "md") or "md").lower()
    if fmt in {"pdf", "docx"} and not out_path:
        out_path = f"{args.target_id}.{fmt}"
    try:
        result = service.report(
            args.target_id,
            fmt=fmt,
            out=out_path,
            branding=getattr(args, "branding", None),
            redact_pii=bool(getattr(args, "redact_pii", False)),
            license_path=getattr(args, "license", None),
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        err = {"status": "error", "errors": [str(exc)]}
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if _is_error(result):
        if args.json:
            _print_json({k: v for k, v in result.items() if k != "content_bytes"})
        else:
            print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])),
                  file=sys.stderr)
        return 1
    if args.json:
        _print_json({k: v for k, v in result.items() if k != "content_bytes"})
    elif fmt in {"pdf", "docx"} or result.get("path"):
        print(
            f"✅ Report written to {result.get('path')} "
            f"({result.get('bytes', 0)} bytes, format={fmt}, redacted={result.get('redacted')})"
        )
    else:
        print(result["content"])
    return 0


def cmd_status(service: InvestigationService, args) -> int:
    result = service.status(args.target_id)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    investigation = result["investigation"]
    stats = result["stats"]
    print(f"Investigation {result['target_id']} [{investigation['status']}]")
    print(f"  raw input: {investigation.get('raw_input', '')[:100]}")
    print(f"  iterations: {investigation.get('iteration_count')}   "
          f"tool calls: {investigation.get('tool_calls')}   "
          f"stop_reason: {investigation.get('stop_reason')}")
    print(f"  entities: {stats.get('entities')}   claims: {stats.get('claims')}   "
          f"contradictions: {stats.get('contradictions')}")
    _print_actions(result.get("candidate_actions", []))
    return 0


def _is_port_available(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host and host != "0.0.0.0" else socket.AF_INET  # nosec B104 - address family check only
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _pick_free_port(host: str, preferred_port: int) -> int:
    for candidate in range(preferred_port + 1, preferred_port + 21):
        if _is_port_available(host, candidate):
            return candidate
    family = socket.AF_INET6 if ":" in host and host != "0.0.0.0" else socket.AF_INET  # nosec B104 - address family check only
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _open_browser_soon(url: str) -> None:
    def _launch() -> None:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass

    timer = threading.Timer(0.6, _launch)
    timer.daemon = True
    timer.start()


def cmd_serve(service: InvestigationService, args) -> int:
    """Launch the FastAPI AI OSINT Hub Web Workbench."""
    host_norm = str(args.host or "127.0.0.1").strip().lower()
    if host_norm not in {"127.0.0.1", "localhost", "::1", "[::1]"}:
        has_token = bool((os.environ.get("AI_OSINT_HUB_API_TOKEN") or "").strip())
        if not has_token and not getattr(args, "unsafe_no_auth", False):
            print(
                f"ERROR: refusing to bind web workbench to non-loopback host {args.host!r} "
                "without AI_OSINT_HUB_API_TOKEN set (or pass --unsafe-no-auth explicitly).",
                file=sys.stderr,
            )
            return 1
    try:
        from hub.web import run as run_web
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: web workbench unavailable: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1
    chosen_port = int(args.port)
    if getattr(args, "command", None) == "web":
        if not _is_port_available(args.host, chosen_port):
            if getattr(args, "no_port_fallback", False):
                print(
                    f"ERROR: port {chosen_port} on {args.host} is already in use",
                    file=sys.stderr,
                )
                return 1
            chosen_port = _pick_free_port(args.host, chosen_port)
            print(f"Port {args.port} is busy; using free port {chosen_port}.")
    url_host = "127.0.0.1" if args.host in {"0.0.0.0", "::"} else args.host  # nosec B104 - display URL normalization only
    url = f"http://{url_host}:{chosen_port}"
    print(f"AI OSINT Hub Intelligence Workbench → {url}")
    if getattr(args, "open", False):
        _open_browser_soon(url)
    run_web(host=args.host, port=chosen_port)
    return 0


def cmd_demo(service: InvestigationService, args) -> int:
    result = service.seed_demo(overwrite=not args.no_overwrite)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(
        f"✅ Seeded synthetic demo case {result.get('target_id')} "
        f"({result.get('title', 'Aurora Meridian')})"
    )
    print(
        f"   entities: {result.get('entity_count')}   "
        f"claims: {result.get('claim_count')}   "
        f"contradictions: {result.get('contradiction_count')}"
    )
    return 0


def cmd_export(service: InvestigationService, args) -> int:
    out_path = Path(args.out) if args.out else Path(f"{args.target_id}{BUNDLE_EXTENSION}")
    try:
        zip_bytes, manifest = service.export_bundle(
            args.target_id,
            out_path=out_path,
            redact_pii=bool(args.redact_pii),
            keep_stripped_media=bool(getattr(args, "keep_stripped_media", False)),
            sign_key=getattr(args, "sign_key", None),
            signer_key_id=getattr(args, "signer_key_id", None),
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        err = {"status": "error", "errors": [str(exc)]}
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    payload = {
        "status": "ok",
        "target_id": args.target_id,
        "path": str(out_path.resolve()),
        "bytes": len(zip_bytes),
        "redacted": bool(manifest.get("redacted", False)),
        "signed": bool(manifest.get("signed", False)),
        "version": manifest.get("version"),
        "manifest": manifest,
    }
    if args.json:
        _print_json(payload)
    else:
        print(
            f"✅ Exported {args.target_id} -> {payload['path']} "
            f"({payload['bytes']} bytes, version={payload['version']}, "
            f"signed={payload['signed']}, redacted={payload['redacted']}, "
            f"files={len(manifest.get('files', {}))})"
        )
    return 0


def cmd_import(service: InvestigationService, args) -> int:
    try:
        result = service.import_bundle(
            args.bundle_path,
            overwrite=bool(args.overwrite),
            new_target_id=args.target_id,
            require_signature=bool(getattr(args, "require_signature", False)),
            trusted_pubkey=getattr(args, "trusted_pubkey", None),
        )
    except (FileNotFoundError, FileExistsError, ValueError, OSError) as exc:
        err = {"status": "error", "errors": [str(exc)]}
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result)
    else:
        print(
            f"✅ Imported {result['target_id']} into {result['path']} "
            f"(files={result.get('file_count')}, redacted={result.get('redacted')})"
        )
    return 0


def cmd_verify_bundle(service: InvestigationService, args) -> int:
    try:
        report = service.verify_bundle(
            args.bundle_path,
            public_key_pem=getattr(args, "pubkey", None),
            trusted_pubkey=getattr(args, "trusted_pubkey", None),
            roe_trusted_pubkeys=getattr(args, "roe_pubkey", None),
            require_signature=bool(getattr(args, "require_signature", False)),
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        err = {
            "valid": False,
            "trust_status": "invalid",
            "chain_valid": False,
            "chain_event_count": 0,
            "errors": [str(exc)],
        }
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        _print_json(report)
    else:
        badge = "✅ VALID" if report.get("valid") else "❌ INVALID"
        print(
            f"{badge} ProofPack target={report.get('target_id') or '-'} "
            f"version={report.get('version') or '-'} trust={report.get('trust_status')} "
            f"(trusted_key_verified={report.get('trusted_key_verified')}, "
            f"self_signed_consistent={report.get('self_signed_consistent')})"
        )
        print(
            f"  audit_chain: valid={report.get('chain_valid')} "
            f"events={report.get('chain_event_count')} "
            f"redacted={report.get('audit_chain_redacted')}"
        )
        if report.get("roe_present"):
            print(
                f"  roe: {report.get('roe_id')} (trust={report.get('roe_trust_status')})"
            )
        for warn in report.get("warnings") or []:
            print(f"  WARN: {warn}", file=sys.stderr)
        for err in report.get("errors") or []:
            print(f"  ERR:  {err}", file=sys.stderr)
    return 0 if report.get("valid") else 1


def cmd_prepare_delivery(service: InvestigationService, args) -> int:
    from hub.receipt import LIMITATION_STATEMENT
    from hub.reporting import EEUnavailableError
    from hub.review import (
        FreezeBlockedError,
        ReviewDecisionsError,
        ReviewError,
        ReviewNotFoundError,
        StaleSnapshotError,
    )

    if args.allow_draft and args.sign_key is not None:
        msg = "Draft deliveries cannot be signed. Remove --sign-key or approve the report first."
        if args.json:
            _print_json({"status": "error", "errors": [msg]})
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 1
    sign_key_val: Optional[Path] = None
    if args.sign_key:
        candidate = Path(args.sign_key).expanduser()
        if not candidate.is_file():
            msg = f"Signing key file not found: {args.sign_key}"
            if args.json:
                _print_json({"status": "error", "errors": [msg]})
            else:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        sign_key_val = candidate

    try:
        result = service.prepare_delivery(
            args.target_id,
            out_dir=args.out,
            fmt=args.format,
            audience=args.audience,
            report_redact_pii=bool(args.redact_pii),
            include_archive=bool(args.include_archive),
            archive_redact_pii=bool(args.archive_redact_pii),
            keep_stripped_media=bool(args.keep_stripped_media),
            expected_snapshot_fingerprint=args.expected_snapshot_fingerprint,
            strict=not bool(args.allow_draft),
            sign_key=sign_key_val,
            signer_key_id=args.signer_key_id,
            trusted_pubkey=args.trusted_pubkey,
            roe_trusted_pubkeys=args.roe_pubkey,
        )
    except (
        ReviewNotFoundError,
        ReviewDecisionsError,
        StaleSnapshotError,
        FreezeBlockedError,
        ReviewError,
        EEUnavailableError,
        ValueError,
        OSError,
    ) as exc:
        if args.json:
            _print_json({"status": "error", "errors": [str(exc)]})
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "status": result["status"],
        "delivery_id": result["delivery_id"],
        "draft": result["draft"],
        "delivery_status": result["delivery_status"],
        "receipt_issued": result["receipt_issued"],
        "trust_status": result["trust_status"],
        "signer_key_id": result["signer_key_id"],
        "receipt_filename": result["receipt_filename"],
        "signature_filename": result["signature_filename"],
        "written_paths": result["written_paths"],
        "verification": result["verification"],
        "limitation_statement": result.get("limitation_statement", LIMITATION_STATEMENT),
    }
    if args.json:
        _print_json(payload)
    else:
        mode = "SIGNED/APPROVED" if result["receipt_issued"] else (
            "UNSIGNED/DRAFT" if result["draft"] else "UNSIGNED/APPROVED"
        )
        print(
            f"Prepared {mode} delivery {result['delivery_id']} "
            f"(trust_status={result['trust_status']}, files={len(result['written_paths'])})"
        )
        for p in result["written_paths"]:
            print(f"  wrote: {p}")
        print(f"  note: {payload['limitation_statement']}")
    return 0


def cmd_verify_delivery(service: InvestigationService, args) -> int:
    try:
        report = service.verify_delivery(
            args.delivery_dir,
            trusted_pubkey=getattr(args, "trusted_pubkey", None),
            roe_trusted_pubkeys=getattr(args, "roe_pubkey", None),
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        err = {
            "valid": False,
            "overall_status": "invalid",
            "signature_status": "missing_receipt",
            "errors": [str(exc)],
        }
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        _print_json(report)
    else:
        badge = "VALID" if report.get("valid") else "INVALID"
        print(
            f"{badge} Delivery {report.get('delivery_id') or '-'} "
            f"status={report.get('overall_status')} sig={report.get('signature_status')} "
            f"report={((report.get('report_result') or {}).get('status'))} "
            f"archive={((report.get('archive_result') or {}).get('status'))}"
        )
        for notice in report.get("notices") or []:
            print(f"  notice: {notice}")
        for warn in report.get("warnings") or []:
            print(f"  warning: {warn}")
        for err in report.get("errors") or []:
            print(f"  error: {err}")
        signed_note = str(report.get("limitations_note") or "").strip()
        if signed_note:
            label = "signed_note" if report.get("signature_status") == "valid_trusted" else "receipt_note (unconfirmed signer)"
            print(f"  {label}: {signed_note}")
        print(f"  note: {report.get('limitation_statement', '')}")
    return 0 if report.get("valid") else 1


def cmd_roe(_service: InvestigationService, args) -> int:
    from hub.security.roe import (
        is_within_roe_window,
        load_roe_file,
        save_roe_file,
        sign_roe,
        verify_roe,
    )
    from hub.security.signing import generate_keypair, write_private_key_file

    action = getattr(args, "roe_action", "")
    try:
        if action == "keygen":
            priv_pem, pub_b64, key_id = generate_keypair()
            priv_path = write_private_key_file(args.out, priv_pem)
            pub_path_str: Optional[str] = None
            if getattr(args, "pub_out", None):
                pub_dst = Path(args.pub_out).expanduser()
                pub_dst.parent.mkdir(parents=True, exist_ok=True)
                tmp = pub_dst.with_name(f".{pub_dst.name}.tmp.{os.getpid()}")
                tmp.write_text(pub_b64 + "\n", encoding="utf-8")
                os.replace(tmp, pub_dst)
                pub_path_str = str(pub_dst.resolve())
            payload = {
                "status": "ok",
                "private_key_path": str(priv_path.resolve()),
                "public_key_path": pub_path_str,
                "key_id": key_id,
                "public_key_b64": pub_b64,
            }
            if args.json:
                _print_json(payload)
            else:
                print(f"✅ Generated Ed25519 keypair {key_id}")
                print(f"  private key: {payload['private_key_path']}")
                if pub_path_str:
                    print(f"  public key:  {pub_path_str}")
                print(f"  public_key_b64: {pub_b64}")
            return 0

        if action == "sign":
            roe = load_roe_file(args.roe_file)
            signed_roe = sign_roe(roe, args.key)
            target_out = args.out or args.roe_file
            saved_path = save_roe_file(signed_roe, target_out)
            payload = {
                "status": "ok",
                "path": str(saved_path.resolve()),
                "roe_id": signed_roe.roe_id,
                "signer_key_id": signed_roe.signer_key_id,
                "public_key_b64": signed_roe.public_key_b64,
            }
            if args.json:
                _print_json(payload)
            else:
                print(
                    f"✅ Signed RoE {signed_roe.roe_id} with {signed_roe.signer_key_id} -> {payload['path']}"
                )
            return 0

        if action == "verify":
            roe = load_roe_file(args.roe_file)
            ver = verify_roe(roe, trusted_pubkeys=getattr(args, "trusted_pubkey", None) or None)
            in_win, win_reason = is_within_roe_window(roe)
            payload = ver.model_dump(mode="json")
            payload["roe_id"] = roe.roe_id
            payload["within_window"] = in_win
            payload["window_reason"] = win_reason
            if args.json:
                _print_json(payload)
            else:
                badge = "✅ TRUSTED" if ver.trust_status == "verified_trusted" else "❌ UNTRUSTED"
                print(
                    f"{badge} RoE {roe.roe_id}: trust_status={ver.trust_status} "
                    f"(trusted_key_verified={ver.trusted_key_verified}, "
                    f"self_signed_consistent={ver.self_signed_consistent})"
                )
                print(f"  reason: {ver.reason}")
                print(f"  window: {win_reason} (within_window={in_win})")
            return 0 if ver.trust_status == "verified_trusted" else 1

        raise ValueError(f"Unknown roe action: {action!r}")
    except (FileNotFoundError, ValueError, OSError) as exc:
        err = {"status": "error", "errors": [str(exc)]}
        if args.json:
            _print_json(err)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def cmd_mcp_config(service: InvestigationService, args) -> int:
    result = service.mcp_config(client=args.client)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"MCP client: {result['client']}")
    print(f"Config path: {result['config_path_hint']}")
    print()
    print(result["snippet_json"])
    return 0


def cmd_list(service: InvestigationService, args) -> int:
    result = service.list_investigations()
    if args.json:
        _print_json(result)
        return 0
    print(f"{result['count']} investigation(s) in "
          f"{InvestigationService().engine().state_root()}:")
    for item in result["investigations"]:
        print(f"  {item['target_id']:32} {item['status']:10} "
              f"iter={item['iterations']:<3} tools={item['tool_calls']:<3} "
              f"{item.get('stop_reason') or ''}")
    return 0


def cmd_analytics(service: InvestigationService, args) -> int:
    result = service.analytics(
        args.target_id, source_id=args.source, dest_id=args.dest
    )
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    summary = result.get("summary", {})
    print(f"Analytics for {result['target_id']}: "
          f"nodes={summary.get('nodes')} edges={summary.get('edges')} "
          f"components={summary.get('components')} communities={summary.get('communities')} "
          f"bridges={summary.get('bridge_entities')} hash_clusters={summary.get('perceptual_hash_clusters')}")
    for item in result.get("top_central_entities", [])[:8]:
        print(f"  {item['entity_id']:22} {item['type']:12} {item['value']:30} "
              f"deg={item['degree']} betw={item['betweenness_centrality']:.4f}")
    sp = result.get("shortest_path")
    if sp:
        if sp.get("found"):
            print(f"  shortest_path ({sp['length']} hops): {' -> '.join(sp['path'])}")
        else:
            print(f"  shortest_path: no path between {sp.get('source_id')} and {sp.get('dest_id')}")
    return 0


def cmd_timeline(service: InvestigationService, args) -> int:
    result = service.timeline(args.target_id)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"Timeline for {result['target_id']} ({result['count']} events):")
    for ev in result.get("events", [])[:40]:
        print(f"  [{ev['timestamp_utc']}] {ev['event_type']:18} {ev['title']} — {str(ev.get('detail', ''))[:80]}")
    return 0


def cmd_findings(service: InvestigationService, args) -> int:
    result = service.findings(args.target_id, rules_dir=getattr(args, "rules_dir", None))
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"Correlated Findings for {result['target_id']} ({result['count']} finding(s)):")
    for item in result.get("findings", []):
        print(
            f"  [{item['severity'].upper():8}] risk={float(item['risk_score']):.1f} "
            f"{item['rule_id']}: {item['title']} — {item['evidence_summary']}"
        )
    return 0


def cmd_diff(service: InvestigationService, args) -> int:
    result = service.diff(args.target_id_a, args.target_id_b)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    summary = result.get("summary", {})
    print(f"Diff {result['target_id_a']} -> {result['target_id_b']}: "
          f"+{summary.get('added_count', 0)} added, "
          f"-{summary.get('removed_count', 0)} removed, "
          f"{summary.get('status_change_count', 0)} status changes, "
          f"{summary.get('new_contradictions_count', 0)} new contradictions")
    return 0


def cmd_ai(service: InvestigationService, args) -> int:
    if args.ai_action == "status":
        result = service.ai_status(probe_local=args.probe)
        if args.json:
            _print_json(result)
            return 0
        print(
            f"AI status: enabled={result.get('enabled')} preset={result.get('preset')} "
            f"provider={result.get('provider')} num_ctx={result.get('num_ctx')} "
            f"keep_alive={result.get('keep_alive')}"
        )
        installed = result.get("installed_models") or []
        missing = result.get("missing_models") or []
        pulls = result.get("pull_commands") or []
        if installed:
            print("  installed models: " + ", ".join(installed))
        if missing:
            print("  missing models:   " + ", ".join(missing))
        if pulls:
            print("  pull commands:    " + " && ".join(pulls))
        return 0
    result = service.ai_reflect(args.target_id, provider=args.provider)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"AI reflection ({result.get('status', 'ok')}): {result.get('summary', '')}")
    return 0


def cmd_overview(service: InvestigationService, args) -> int:
    result = service.overview(args.target_id)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    subj = result.get("subject") or {}
    counts = result.get("counts") or {}
    print(f"Overview {result['target_id']} — {subj.get('name') or result.get('raw_input', '')}")
    print(
        f"  accounts={counts.get('accounts', 0)} emails={counts.get('emails', 0)} "
        f"phones={counts.get('phones', 0)} domains={counts.get('domains', 0)} "
        f"repos={counts.get('repos', 0)} visuals={counts.get('visuals', 0)} "
        f"alerts={counts.get('alerts', 0)}"
    )
    for acc in result.get("accounts", [])[:12]:
        print(f"  [{acc['status']}] {acc['platform']}: {acc['url'] or acc['handle']} ({acc['confidence']:.2f})")
    return 0


def cmd_visuals(service: InvestigationService, args) -> int:
    if getattr(args, "upload", None):
        upload_path = Path(args.upload).expanduser()
        if not upload_path.is_file():
            err = {"status": "error", "errors": [f"file not found: {upload_path}"]}
            if args.json:
                _print_json(err)
            else:
                print(f"ERROR: file not found: {upload_path}", file=sys.stderr)
            return 1
        result = service.upload_visual(
            args.target_id,
            upload_path.name,
            upload_path.read_bytes(),
            source_label=getattr(args, "label", None) or "uploaded",
        )
    else:
        result = service.visuals(args.target_id)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    items = result.get("items") or ([result["item"]] if result.get("item") else [])
    print(f"Visuals for {result['target_id']} ({len(items)} item(s)):")
    for item in items:
        print(
            f"  {item.get('filename') or item.get('id')} [{item.get('source_label')}] "
            f"{item.get('width')}x{item.get('height')} phash={item.get('phash') or '-'}"
        )
    return 0


def cmd_cancel(service: InvestigationService, args) -> int:
    result = service.cancel_investigation(args.target_id, reason=args.reason)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(
        f"Cancelled {result['target_id']} -> "
        f"{result.get('run_status') or result.get('status')} ({result.get('stop_reason')})"
    )
    return 0


def cmd_delete(service: InvestigationService, args) -> int:
    result = service.delete_investigation(args.target_id)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"Deleted investigation {result['target_id']}")
    return 0


def cmd_rename(service: InvestigationService, args) -> int:
    result = service.rename_investigation(args.target_id, args.title)
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"Renamed {result['target_id']} -> {result.get('title')}")
    return 0


def cmd_resolve(service: InvestigationService, args) -> int:
    result = service.resolve_contradiction(
        args.target_id,
        args.contradiction_id,
        winning_claim_id=args.winner,
        note=args.note or "",
    )
    if args.json:
        _print_json(result)
        return 1 if _is_error(result) else 0
    if _is_error(result):
        print("ERROR: " + "; ".join(result.get("errors", ["unknown error"])), file=sys.stderr)
        return 1
    print(f"Resolved contradiction {args.contradiction_id} on {args.target_id}")
    return 0


def cmd_ingest(service: InvestigationService, args) -> int:
    """Multi-scanner pentest engagement ingestion & correlation commands."""
    from hub.ingest.exporters import (
        export_ghostwriter_graphql,
        export_markdown,
        export_sarif,
    )
    from hub.ingest.models import Engagement, ScopeRule, ScopeRuleType, ScopeTargetKind
    from hub.ingest.pipeline import IngestionPipeline
    from hub.ingest.store import EngagementStore

    ledger_path = Path(service.engine().state_root()).resolve() / "engagements.sqlite3"
    store = EngagementStore(ledger_path)
    try:
        action = args.ingest_action
        if action == "create":
            eng_kwargs: dict[str, Any] = {
                "client_name": args.client,
                "roe_reference": args.roe_ref or "",
                "start_date": args.start_date or "",
                "end_date": args.end_date or "",
                "retention_days": int(args.retention_days),
            }
            if args.id:
                eng_kwargs["id"] = args.id
            eng = store.create_engagement(Engagement(**eng_kwargs))
            rules: list[ScopeRule] = []
            for dom in args.allow_domain or []:
                rules.append(
                    ScopeRule(
                        engagement_id=eng.id,
                        rule_type=ScopeRuleType.ALLOW,
                        target_kind=ScopeTargetKind.DOMAIN,
                        value=dom,
                    )
                )
            for cidr in args.allow_cidr or []:
                rules.append(
                    ScopeRule(
                        engagement_id=eng.id,
                        rule_type=ScopeRuleType.ALLOW,
                        target_kind=ScopeTargetKind.CIDR,
                        value=cidr,
                    )
                )
            for ip_val in args.allow_ip or []:
                rules.append(
                    ScopeRule(
                        engagement_id=eng.id,
                        rule_type=ScopeRuleType.ALLOW,
                        target_kind=ScopeTargetKind.IP,
                        value=ip_val,
                    )
                )
            for dom in args.exclude_domain or []:
                rules.append(
                    ScopeRule(
                        engagement_id=eng.id,
                        rule_type=ScopeRuleType.EXCLUDE,
                        target_kind=ScopeTargetKind.DOMAIN,
                        value=dom,
                    )
                )
            for cidr in args.exclude_cidr or []:
                rules.append(
                    ScopeRule(
                        engagement_id=eng.id,
                        rule_type=ScopeRuleType.EXCLUDE,
                        target_kind=ScopeTargetKind.CIDR,
                        value=cidr,
                    )
                )
            if rules:
                store.replace_scope_rules(eng.id, rules)
            payload = {"engagement": eng.model_dump(mode="json"), "scope_rules": len(rules)}
            if args.json:
                _print_json(payload)
            else:
                print(f"Created engagement {eng.id} ({eng.client_name}) with {len(rules)} scope rule(s)")
            return 0

        if action == "case":
            from hub.ingest.case_bridge import RoEValidationError, StrictScopeViolationError

            artifact_file = Path(args.artifact_path)
            if not artifact_file.is_file():
                raise FileNotFoundError(f"scan artifact not found: {artifact_file}")
            raw_bytes = artifact_file.read_bytes()
            try:
                summary = service.ingest_case_scan(
                    args.case_id,
                    raw_bytes,
                    filename=artifact_file.name,
                    strict_scope=bool(args.strict_scope),
                    scanner_hint=args.scanner,
                    engagement_store=store,
                )
            except StrictScopeViolationError as exc:
                if args.json:
                    _print_json({
                        "status": "rejected",
                        "code": "ingest_rejected_strict_scope",
                        "errors": [str(exc)],
                        "summary": exc.summary,
                    })
                else:
                    print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            except RoEValidationError as exc:
                if args.json:
                    _print_json({"status": "rejected", "errors": [str(exc)]})
                else:
                    print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            if args.json:
                _print_json(summary)
            else:
                print(
                    f"Case {summary['case_id']} ingested {summary['scanner']} scan "
                    f"(replay={summary['idempotent_replay']}, parsed={summary['parsed_records']}, "
                    f"quarantined={summary['quarantined_out_of_scope']}, "
                    f"redactions={summary['redactions_applied']}, "
                    f"attack_paths={summary['attack_paths_triggered']})"
                )
            return 0

        if action == "scan":
            pipeline = IngestionPipeline(store)
            result = pipeline.ingest_file(
                args.engagement_id,
                args.artifact_path,
                scanner_hint=args.scanner,
            )
            payload = result.model_dump(mode="json")
            if args.json:
                _print_json(payload)
            else:
                print(
                    f"Ingested {result.scan_run.scanner.value} run {result.scan_run.id} "
                    f"(duplicate={result.idempotent_duplicate}, "
                    f"findings={result.in_scope_findings}, quarantined={result.quarantined_out_of_scope})"
                )
            return 0

        if action == "status":
            eng = store.get_engagement(args.engagement_id)
            if eng is None:
                raise LookupError(f"engagement not found: {args.engagement_id}")
            payload = {
                "engagement": eng.model_dump(mode="json"),
                "scan_runs": [r.model_dump(mode="json") for r in store.list_scan_runs(args.engagement_id)],
                "assets": len(store.list_assets(args.engagement_id)),
                "services": len(store.list_services(args.engagement_id)),
                "findings": len(store.list_findings(args.engagement_id)),
                "correlated_issues": len(store.list_correlated_issues(args.engagement_id)),
                "quarantined_out_of_scope": len(store.list_out_of_scope(args.engagement_id)),
            }
            if args.json:
                _print_json(payload)
            else:
                print(
                    f"Engagement {eng.id} ({eng.client_name}): "
                    f"scans={len(payload['scan_runs'])}, assets={payload['assets']}, "
                    f"services={payload['services']}, findings={payload['findings']}, "
                    f"issues={payload['correlated_issues']}, quarantined={payload['quarantined_out_of_scope']}"
                )
            return 0

        if action == "export":
            fmt = (args.format or "sarif").strip().lower()
            if fmt == "sarif":
                out_text = json.dumps(export_sarif(store, args.engagement_id), indent=2)
            elif fmt in ("md", "markdown"):
                out_text = export_markdown(store, args.engagement_id)
            elif fmt in ("ghostwriter", "graphql"):
                out_text = json.dumps(export_ghostwriter_graphql(store, args.engagement_id), indent=2)
            else:
                raise ValueError(f"unsupported export format: {fmt}")
            if args.out:
                Path(args.out).write_text(out_text, encoding="utf-8")
                if args.json:
                    _print_json({"status": "exported", "format": fmt, "path": args.out})
                else:
                    print(f"Exported {fmt} report -> {args.out}")
            else:
                print(out_text)
            return 0

        if action == "purge":
            attestation = store.purge_engagement(args.engagement_id)
            if attestation is None:
                raise LookupError(f"engagement not found: {args.engagement_id}")
            if args.json:
                _print_json(attestation)
            else:
                print(
                    f"Purged engagement {args.engagement_id} "
                    f"(attestation={attestation['attestation_sha256'][:16]}...)"
                )
            return 0
        return 1
    finally:
        store.close()


# ════════════════════════════════════════════════════════════════════════
# Parser
# ════════════════════════════════════════════════════════════════════════

def _parse_scope(args) -> Optional[dict[str, Any]]:
    scope: dict[str, Any] = {}
    if getattr(args, "profile", None):
        scope["profile"] = str(args.profile).strip().lower()
    for arg_name, scope_key in (
        ("allow_domain", "allow_domains"),
        ("deny_domain", "deny_domains"),
        ("allow_ip", "allow_ips"),
        ("allow_cidr", "allow_cidrs"),
        ("deny_cidr", "deny_cidrs"),
        ("allow_asn", "allow_asns"),
        ("deny_url", "deny_urls"),
        ("allow_entity", "allow_entities"),
        ("deny_entity", "deny_entities"),
    ):
        val = getattr(args, arg_name, None)
        if val:
            scope[scope_key] = list(val)
    if getattr(args, "allow_active_recon", None) is not None:
        scope["allow_active_recon"] = args.allow_active_recon
    if getattr(args, "allow_authorized_tools", False):
        scope["allow_authorized_tools"] = True
    if getattr(args, "roe", None):
        from hub.security.roe import load_roe_file

        scope["roe"] = load_roe_file(args.roe).model_dump(mode="json")
    if getattr(args, "trusted_pubkey", None):
        from hub.security.roe import resolve_trusted_pubkeys

        scope["trusted_roe_pubkeys"] = resolve_trusted_pubkeys(args.trusted_pubkey)
    if getattr(args, "require_signed_roe", False):
        scope["require_signed_roe"] = True
    if getattr(args, "proxy", None):
        scope["proxy_url"] = str(args.proxy).strip()
    if getattr(args, "ua_profile", None):
        scope["ua_profile"] = str(args.ua_profile).strip().lower()
    if getattr(args, "target_max_rps", None) is not None:
        scope["target_max_rps"] = float(args.target_max_rps)
    return scope or None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-osint-hub",
        description="Autonomous, evidence-cited OSINT investigation (ERKG + pivot engine).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {CLI_VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    tools = subparsers.add_parser("tools", help="live capability health check")
    tools.add_argument("--refresh", action="store_true", help="force a live re-check")
    tools.add_argument("--json", action="store_true")
    tools.set_defaults(handler=cmd_tools)

    doctor = subparsers.add_parser(
        "doctor",
        help="verify every tool with a real --version/--help smoke check")
    doctor.add_argument("--provision", action="store_true",
                        help="install missing tools into the managed bin dirs first")
    doctor.add_argument("--no-smoke", action="store_true",
                        help="inventory binaries without running --version/--help smoke checks")
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(handler=cmd_doctor)

    auth = subparsers.add_parser(
        "auth", help="API credential vault (masked status / set keys)")
    auth_sub = auth.add_subparsers(dest="auth_action", required=True)
    auth_status = auth_sub.add_parser("status", help="show provider auth status")
    auth_status.add_argument("--json", action="store_true")
    auth_status.set_defaults(handler=cmd_auth)
    auth_set = auth_sub.add_parser("set", help="save a provider credential")
    auth_set.add_argument(
        "provider",
        choices=["github", "virustotal", "shodan", "censys", "hunter", "serpapi", "tineye"],
    )
    auth_set.add_argument("value", help="API key / token / Censys API ID")
    auth_set.add_argument("--censys-secret", default=None,
                          help="Censys API Secret (when provider=censys)")
    auth_set.add_argument("--censys-token", default=None,
                          help="Censys Bearer PAT (alternative to id/secret)")
    auth_set.add_argument("--json", action="store_true")
    auth_set.set_defaults(handler=cmd_auth)
    auth_del = auth_sub.add_parser("delete", help="remove a stored provider credential")
    auth_del.add_argument(
        "provider",
        choices=["github", "virustotal", "shodan", "censys", "hunter", "serpapi", "tineye"],
    )
    auth_del.add_argument("--json", action="store_true")
    auth_del.set_defaults(handler=cmd_auth)
    auth_tst = auth_sub.add_parser("test", help="test a configured provider credential")
    auth_tst.add_argument(
        "provider",
        choices=["github", "virustotal", "shodan", "censys", "hunter", "serpapi", "tineye"],
    )
    auth_tst.add_argument("--json", action="store_true")
    auth_tst.set_defaults(handler=cmd_auth)

    investigate = subparsers.add_parser(
        "investigate", help="run the autonomous investigation loop")
    investigate.add_argument(
        "raw_input",
        nargs="?",
        default="",
        help="seed intelligence (name, email, username, domain, text; optional when structured flags are given)",
    )
    investigate.add_argument("--target-id", default=None)
    investigate.add_argument("--max-iterations", type=int, default=None)
    investigate.add_argument("--max-tool-calls", type=int, default=None)
    investigate.add_argument("--timeout-sec", type=int, default=None)
    investigate.add_argument("--min-pivot-threshold", type=float, default=None)
    investigate.add_argument("--max-concurrent", type=int, default=None)
    investigate.add_argument("--name", default=None,
                             help="structured subject full name (Phase 8 intake)")
    investigate.add_argument("--username", action="append", default=None,
                             help="structured username clue (repeatable)")
    investigate.add_argument("--email", action="append", default=None,
                             help="structured email clue (repeatable)")
    investigate.add_argument("--domain", action="append", default=None,
                             help="structured domain clue (repeatable)")
    investigate.add_argument("--phone", action="append", default=None,
                             help="structured phone clue (repeatable)")
    investigate.add_argument("--url", action="append", default=None,
                             help="structured URL clue (repeatable)")
    investigate.add_argument("--ip", action="append", default=None,
                             help="structured IP clue (repeatable)")
    investigate.add_argument("--org", default=None,
                             help="structured organization clue")
    investigate.add_argument("--location", default=None,
                             help="structured location clue")
    investigate.add_argument("--image", action="append", default=None,
                             help="seed photo/image path for EXIF/OCR/pHash intake (repeatable)")
    investigate.add_argument("--profile", choices=["passive", "standard", "deep"], default=None,
                             help="operational profile (passive, standard, deep)")
    investigate.add_argument("--default-region", default=None,
                             help="optional ISO-3166 region code for local phone normalization")
    investigate.add_argument("--allow-domain", action="append", default=None,
                             help="scope allowlist domain (repeatable)")
    investigate.add_argument("--deny-domain", action="append", default=None,
                             help="scope denylist domain/IP (repeatable)")
    investigate.add_argument("--allow-ip", action="append", default=None,
                             help="scope allowlist IP (repeatable)")
    investigate.add_argument("--allow-cidr", action="append", default=None,
                             help="scope allowlist CIDR block (repeatable)")
    investigate.add_argument("--deny-cidr", action="append", default=None,
                             help="scope denylist CIDR block (repeatable)")
    investigate.add_argument("--allow-asn", action="append", default=None,
                             help="scope allowlist ASN (repeatable)")
    investigate.add_argument("--deny-url", action="append", default=None,
                             help="scope denylist URL prefix or path regex (repeatable)")
    investigate.add_argument("--allow-entity", action="append", default=None,
                             help="scope allowlist entity (repeatable)")
    investigate.add_argument("--deny-entity", action="append", default=None,
                             help="scope denylist entity (repeatable)")
    investigate.add_argument("--allow-active-recon", action="store_true", default=None)
    investigate.add_argument("--allow-authorized-tools", action="store_true", default=False)
    investigate.add_argument("--roe", default=None,
                             help="path to signed Rules of Engagement JSON/YAML envelope")
    investigate.add_argument("--trusted-pubkey", action="append", default=None,
                             help="pinned Ed25519 public key (base64, PEM, or path) for RoE verification")
    investigate.add_argument("--require-signed-roe", action="store_true", default=False,
                             help="fail closed unless a verified signed RoE envelope is active")
    investigate.add_argument("--proxy", default=None,
                             help="optional egress proxy URL (http, https, socks5, socks5h)")
    investigate.add_argument("--ua-profile", choices=["default", "browser", "minimal"], default=None,
                             help="HTTP User-Agent profile for builtin collectors")
    investigate.add_argument("--target-max-rps", type=float, default=None,
                             help="unified per-target-host max requests/second (default 5.0)")
    investigate.add_argument("--no-reflection", action="store_true",
                             help="skip the quarantine-safe LLM reflection packet")
    investigate.add_argument("--report", choices=["md", "json", "html"], default=None,
                             help="also generate the evidence-cited dossier")
    investigate.add_argument("--out", default=None, help="write report to this path")
    investigate.add_argument("--json", action="store_true")
    investigate.set_defaults(handler=cmd_investigate)

    step = subparsers.add_parser("step", help="execute one pivot cycle")
    step.add_argument("target_id")
    step.add_argument("--action", default=None,
                      help="pivot_id to execute (must come from status/investigate output)")
    step.add_argument("--json", action="store_true")
    step.set_defaults(handler=cmd_step)

    graph = subparsers.add_parser("graph", help="query ERKG state")
    graph.add_argument("target_id")
    graph.add_argument("--view", default="summary",
                       choices=["summary", "entities", "claims", "contradictions",
                                "hypotheses", "ledger", "provenance", "json"])
    graph.add_argument("--json", action="store_true")
    graph.set_defaults(handler=cmd_graph)

    report = subparsers.add_parser("report", help="evidence-cited dossier")
    report.add_argument("target_id")
    report.add_argument("--format", choices=["md", "json", "html", "pdf", "docx"], default="md")
    report.add_argument("--out", default=None)
    report.add_argument("--branding", default=None,
                        help="path to YAML/JSON consultancy branding config (for EE pdf/docx)")
    report.add_argument("--redact-pii", action="store_true",
                        help="scrub emails, phones, person names, GPS & secret tokens from report")
    report.add_argument("--license", default=None,
                        help="path to signed EE license JSON for pdf/docx export")
    report.add_argument("--json", action="store_true")
    report.set_defaults(handler=cmd_report)

    serve = subparsers.add_parser(
        "serve", help="run the FastAPI Web Workbench (UI + REST + SSE)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--unsafe-no-auth", action="store_true",
                       help="allow binding non-loopback host without AI_OSINT_HUB_API_TOKEN")
    serve.set_defaults(handler=cmd_serve)

    web_cmd = subparsers.add_parser(
        "web", help="launch the Web Workbench (auto-picks free port; optional browser open)")
    web_cmd.add_argument("--host", default="127.0.0.1")
    web_cmd.add_argument("--port", type=int, default=8000)
    web_cmd.add_argument("--open", action="store_true",
                         help="open the workbench URL in the default browser")
    web_cmd.add_argument("--no-port-fallback", action="store_true",
                         help="fail instead of selecting a free port if --port is busy")
    web_cmd.add_argument("--unsafe-no-auth", action="store_true",
                         help="allow binding non-loopback host without AI_OSINT_HUB_API_TOKEN")
    web_cmd.set_defaults(handler=cmd_serve)

    demo_cmd = subparsers.add_parser(
        "demo", help="seed the offline synthetic Aurora Meridian demo investigation")
    demo_cmd.add_argument("--no-overwrite", action="store_true",
                          help="refuse to overwrite an existing demo case")
    demo_cmd.add_argument("--json", action="store_true")
    demo_cmd.set_defaults(handler=cmd_demo)

    export_cmd = subparsers.add_parser(
        "export", help="export a case into a verified .osintcase.zip bundle")
    export_cmd.add_argument("target_id")
    export_cmd.add_argument("--out", default=None, help="output .osintcase.zip path")
    export_cmd.add_argument("--redact-pii", action="store_true",
                            help="scrub PII/tokens in exported DB and omit media unless --keep-stripped-media is set")
    export_cmd.add_argument("--keep-stripped-media", action="store_true",
                            help="re-encode images without EXIF/GPS when exporting with --redact-pii")
    export_cmd.add_argument("--sign-key", default=None,
                            help="Ed25519 private key PEM/file to sign ProofPack v3 manifest.sig")
    export_cmd.add_argument("--signer-key-id", default=None,
                            help="optional human-readable signer key identifier")
    export_cmd.add_argument("--json", action="store_true")
    export_cmd.set_defaults(handler=cmd_export)

    import_cmd = subparsers.add_parser(
        "import", help="verify and import a .osintcase.zip case bundle")
    import_cmd.add_argument("bundle_path")
    import_cmd.add_argument("--overwrite", action="store_true",
                            help="replace an existing case with the same target_id")
    import_cmd.add_argument("--target-id", default=None,
                            help="override target_id on import")
    import_cmd.add_argument("--require-signature", action="store_true", default=False,
                            help="reject unsigned legacy v2.0.0 bundles")
    import_cmd.add_argument("--trusted-pubkey", action="append", default=None,
                            help="pinned Ed25519 public key (base64, PEM, or path)")
    import_cmd.add_argument("--json", action="store_true")
    import_cmd.set_defaults(handler=cmd_import)

    verify_cmd = subparsers.add_parser(
        "verify-bundle", help="independently verify a .osintcase.zip ProofPack bundle")
    verify_cmd.add_argument("bundle_path")
    verify_cmd.add_argument("--pubkey", default=None,
                            help="Ed25519 public key PEM/base64/file to verify bundle signature against")
    verify_cmd.add_argument("--trusted-pubkey", action="append", default=None,
                            help="pinned trusted Ed25519 public key (base64, PEM, or path)")
    verify_cmd.add_argument("--roe-pubkey", action="append", default=None,
                            help="pinned trusted Ed25519 public key for roe.json if distinct from bundle signer")
    verify_cmd.add_argument("--require-signature", action="store_true", default=False,
                            help="fail verification if the bundle is unsigned")
    verify_cmd.add_argument("--json", action="store_true")
    verify_cmd.set_defaults(handler=cmd_verify_bundle)

    prep_deliv = subparsers.add_parser(
        "prepare-delivery",
        help="freeze one case revision and emit opaque-named deliverables + optional signed receipt",
    )
    prep_deliv.add_argument("target_id")
    prep_deliv.add_argument("--out", required=True, help="output directory for delivery package")
    prep_deliv.add_argument(
        "--format",
        choices=("md", "json", "html", "pdf", "docx"),
        default="md",
        help="report format (default: md)",
    )
    prep_deliv.add_argument(
        "--audience",
        choices=("client_redacted", "internal_review"),
        default="client_redacted",
    )
    prep_deliv.add_argument("--include-archive", action="store_true", default=False)
    prep_deliv.add_argument(
        "--redact-pii",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="redact PII/secrets in delivered report (default: true)",
    )
    prep_deliv.add_argument(
        "--archive-redact-pii",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="redact PII/secrets in delivered archive when --include-archive is set (default: true)",
    )
    prep_deliv.add_argument("--keep-stripped-media", action="store_true", default=False)
    prep_deliv.add_argument("--expected-snapshot-fingerprint", default=None)
    prep_deliv.add_argument("--sign-key", default=None, help="Ed25519 private key PEM file path")
    prep_deliv.add_argument("--signer-key-id", default=None)
    prep_deliv.add_argument("--trusted-pubkey", action="append", default=None)
    prep_deliv.add_argument("--roe-pubkey", action="append", default=None)
    prep_deliv.add_argument("--allow-draft", action="store_true", default=False)
    prep_deliv.add_argument("--json", action="store_true")
    prep_deliv.set_defaults(handler=cmd_prepare_delivery)

    ver_deliv = subparsers.add_parser(
        "verify-delivery",
        help="offline-verify a delivery package directory and detached Ed25519 receipt",
    )
    ver_deliv.add_argument("delivery_dir")
    ver_deliv.add_argument("--trusted-pubkey", action="append", default=None)
    ver_deliv.add_argument("--roe-pubkey", action="append", default=None)
    ver_deliv.add_argument("--json", action="store_true")
    ver_deliv.set_defaults(handler=cmd_verify_delivery)

    roe_cmd = subparsers.add_parser(
        "roe", help="manage Ed25519 signing keys and signed Rules of Engagement envelopes")
    roe_sub = roe_cmd.add_subparsers(dest="roe_action", required=True)

    roe_keygen = roe_sub.add_parser("keygen", help="generate a new Ed25519 keypair")
    roe_keygen.add_argument("--out", required=True, help="output path for PKCS8 private key PEM (0600)")
    roe_keygen.add_argument("--pub-out", default=None, help="optional path to write base64 public key")
    roe_keygen.add_argument("--json", action="store_true")
    roe_keygen.set_defaults(handler=cmd_roe)

    roe_sign = roe_sub.add_parser("sign", help="sign an RoE JSON/YAML file with an Ed25519 private key")
    roe_sign.add_argument("roe_file")
    roe_sign.add_argument("--key", required=True, help="Ed25519 private key PEM or file path")
    roe_sign.add_argument("--out", default=None, help="optional output file path (defaults to overwriting roe_file)")
    roe_sign.add_argument("--json", action="store_true")
    roe_sign.set_defaults(handler=cmd_roe)

    roe_verify = roe_sub.add_parser("verify", help="verify an RoE envelope signature against pinned trusted keys")
    roe_verify.add_argument("roe_file")
    roe_verify.add_argument("--trusted-pubkey", action="append", default=None,
                            help="pinned Ed25519 public key (base64, PEM, or path)")
    roe_verify.add_argument("--json", action="store_true")
    roe_verify.set_defaults(handler=cmd_roe)

    mcp_cfg_cmd = subparsers.add_parser(
        "mcp-config", help="print ready-to-paste MCP server config for an AI client")
    mcp_cfg_cmd.add_argument(
        "--client",
        choices=["antigravity", "claude", "cursor", "vscode"],
        default="antigravity",
    )
    mcp_cfg_cmd.add_argument("--json", action="store_true")
    mcp_cfg_cmd.set_defaults(handler=cmd_mcp_config)

    status = subparsers.add_parser("status", help="current state + ranked pivots")
    status.add_argument("target_id")
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=cmd_status)

    listing = subparsers.add_parser("list", help="list stored investigations")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(handler=cmd_list)

    analytics = subparsers.add_parser("analytics", help="graph centrality, clusters, bridges & path")
    analytics.add_argument("target_id")
    analytics.add_argument("--source", default=None, help="source entity_id for shortest path")
    analytics.add_argument("--dest", default=None, help="destination entity_id for shortest path")
    analytics.add_argument("--json", action="store_true")
    analytics.set_defaults(handler=cmd_analytics)

    timeline = subparsers.add_parser("timeline", help="chronological investigation event timeline")
    timeline.add_argument("target_id")
    timeline.add_argument("--json", action="store_true")
    timeline.set_defaults(handler=cmd_timeline)

    diff = subparsers.add_parser("diff", help="compare two investigations")
    diff.add_argument("target_id_a")
    diff.add_argument("target_id_b")
    diff.add_argument("--json", action="store_true")
    diff.set_defaults(handler=cmd_diff)

    ai_cmd = subparsers.add_parser("ai", help="AI status and quarantined case reflection")
    ai_sub = ai_cmd.add_subparsers(dest="ai_action", required=True)
    ai_status = ai_sub.add_parser("status", help="show masked AI configuration & health")
    ai_status.add_argument("--probe", action="store_true", help="probe local Ollama/LM Studio")
    ai_status.add_argument("--json", action="store_true")
    ai_status.set_defaults(handler=cmd_ai)
    ai_reflect = ai_sub.add_parser("reflect", help="run quarantined reflection on a case")
    ai_reflect.add_argument("target_id")
    ai_reflect.add_argument("--provider", default=None)
    ai_reflect.add_argument("--json", action="store_true")
    ai_reflect.set_defaults(handler=cmd_ai)

    overview_cmd = subparsers.add_parser("overview", help="human-friendly case overview")
    overview_cmd.add_argument("target_id")
    overview_cmd.add_argument("--json", action="store_true")
    overview_cmd.set_defaults(handler=cmd_overview)

    visuals_cmd = subparsers.add_parser("visuals", help="list or upload case visual/photo forensics")
    visuals_cmd.add_argument("target_id")
    visuals_cmd.add_argument("--upload", default=None, help="path to an image file to inspect and attach")
    visuals_cmd.add_argument("--label", default="uploaded", help="source label for uploaded image")
    visuals_cmd.add_argument("--json", action="store_true")
    visuals_cmd.set_defaults(handler=cmd_visuals)

    cancel_cmd = subparsers.add_parser("cancel", help="cancel an active investigation")
    cancel_cmd.add_argument("target_id")
    cancel_cmd.add_argument("--reason", default="cancelled_by_operator")
    cancel_cmd.add_argument("--json", action="store_true")
    cancel_cmd.set_defaults(handler=cmd_cancel)

    delete_cmd = subparsers.add_parser("delete", help="permanently delete an investigation")
    delete_cmd.add_argument("target_id")
    delete_cmd.add_argument("--json", action="store_true")
    delete_cmd.set_defaults(handler=cmd_delete)

    rename_cmd = subparsers.add_parser("rename", help="update investigation title")
    rename_cmd.add_argument("target_id")
    rename_cmd.add_argument("title")
    rename_cmd.add_argument("--json", action="store_true")
    rename_cmd.set_defaults(handler=cmd_rename)

    resolve_cmd = subparsers.add_parser("resolve", help="resolve an ERKG contradiction")
    resolve_cmd.add_argument("target_id")
    resolve_cmd.add_argument("contradiction_id")
    resolve_cmd.add_argument("--winner", default=None, help="winning claim_id")
    resolve_cmd.add_argument("--note", default="", help="resolution note")
    resolve_cmd.add_argument("--json", action="store_true")
    resolve_cmd.set_defaults(handler=cmd_resolve)

    findings_cmd = subparsers.add_parser("findings", help="evaluate YAML attack-path correlation findings")
    findings_cmd.add_argument("target_id")
    findings_cmd.add_argument("--rules-dir", default=None, help="optional directory of extra YAML rules")
    findings_cmd.add_argument("--json", action="store_true")
    findings_cmd.set_defaults(handler=cmd_findings)

    ingest_cmd = subparsers.add_parser(
        "ingest", help="scope-aware multi-scanner pentest ingestion & correlation ledger"
    )
    ingest_sub = ingest_cmd.add_subparsers(dest="ingest_action", required=True)

    ing_create = ingest_sub.add_parser("create", help="create an engagement with default-deny scope")
    ing_create.add_argument("--id", default=None)
    ing_create.add_argument("--client", required=True)
    ing_create.add_argument("--roe-ref", default="")
    ing_create.add_argument("--start-date", default="")
    ing_create.add_argument("--end-date", default="")
    ing_create.add_argument("--retention-days", type=int, default=30)
    ing_create.add_argument("--allow-domain", action="append", default=None)
    ing_create.add_argument("--allow-cidr", action="append", default=None)
    ing_create.add_argument("--allow-ip", action="append", default=None)
    ing_create.add_argument("--exclude-domain", action="append", default=None)
    ing_create.add_argument("--exclude-cidr", action="append", default=None)
    ing_create.add_argument("--json", action="store_true")
    ing_create.set_defaults(handler=cmd_ingest)

    ing_case = ingest_sub.add_parser(
        "case", help="ingest a scanner artifact into an investigation Case ERKG & Custody chain"
    )
    ing_case.add_argument("case_id")
    ing_case.add_argument("artifact_path")
    ing_case.add_argument("--scanner", choices=["nmap", "nuclei", "bbot"], default=None)
    ing_case.add_argument(
        "--strict-scope",
        action="store_true",
        help="abort with zero Case ERKG mutation if any record violates Case/RoE scope",
    )
    ing_case.add_argument("--json", action="store_true")
    ing_case.set_defaults(handler=cmd_ingest)

    ing_scan = ingest_sub.add_parser("scan", help="ingest Nmap XML, Nuclei JSON/JSONL, or BBOT NDJSON")
    ing_scan.add_argument("engagement_id")
    ing_scan.add_argument("artifact_path")
    ing_scan.add_argument("--scanner", choices=["nmap", "nuclei", "bbot"], default=None)
    ing_scan.add_argument("--json", action="store_true")
    ing_scan.set_defaults(handler=cmd_ingest)

    ing_status = ingest_sub.add_parser("status", help="summarize engagement ledger counts")
    ing_status.add_argument("engagement_id")
    ing_status.add_argument("--json", action="store_true")
    ing_status.set_defaults(handler=cmd_ingest)

    ing_export = ingest_sub.add_parser("export", help="export engagement findings (sarif|md|ghostwriter)")
    ing_export.add_argument("engagement_id")
    ing_export.add_argument("--format", choices=["sarif", "md", "ghostwriter"], default="sarif")
    ing_export.add_argument("--out", default=None)
    ing_export.add_argument("--json", action="store_true")
    ing_export.set_defaults(handler=cmd_ingest)

    ing_purge = ingest_sub.add_parser("purge", help="delete engagement data and emit attestation")
    ing_purge.add_argument("engagement_id")
    ing_purge.add_argument("--json", action="store_true")
    ing_purge.set_defaults(handler=cmd_ingest)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    service = InvestigationService()
    try:
        return int(args.handler(service, args))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI boundary returns clean errors
        if getattr(args, "json", False):
            print(json.dumps({"status": "error",
                              "errors": [f"{type(exc).__name__}: {exc}"]}))
        else:
            print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
