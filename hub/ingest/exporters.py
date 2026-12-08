"""Deterministic downstream engagement exporters: SARIF 2.1.0, Markdown, Ghostwriter GraphQL."""

from __future__ import annotations

from typing import Any

from hub.ingest.models import Severity
from hub.ingest.store import EngagementStore

__all__ = [
    "export_sarif",
    "export_markdown",
    "export_ghostwriter_graphql",
]

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def export_sarif(store: EngagementStore, engagement_id: str) -> dict[str, Any]:
    """Export engagement findings in deterministic SARIF 2.1.0 JSON format."""
    eng = store.get_engagement(engagement_id)
    if eng is None:
        raise LookupError(f"Engagement not found: {engagement_id}")

    assets = {a.id: a for a in store.list_assets(engagement_id)}
    services = {s.id: s for s in store.list_services(engagement_id)}
    findings = store.list_findings(engagement_id)

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rule_id = f.cve_ids[0] if f.cve_ids else f.fingerprint_sha256[:12]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "properties": {
                    "cwe": f.cwe_ids,
                    "cve": f.cve_ids,
                    "cpe_23": f.cpe_23,
                },
            }
        asset = assets.get(f.asset_id)
        svc = services.get(f.service_id or "")
        uri = f.matched_url or (
            f"{svc.protocol}://{asset.canonical_key}:{svc.port}"
            if (asset and svc)
            else (asset.canonical_key if asset else f.asset_id)
        )
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {
                "text": f"[{f.tool.value}] [{f.severity.value}/{f.confidence.value}] {f.title}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    }
                }
            ],
            "fingerprints": {
                "primaryLocationLineHash": f.fingerprint_sha256,
            },
            "properties": {
                "finding_id": f.id,
                "status": f.status.value,
                "tool": f.tool.value,
                "confidence": f.confidence.value,
                "correlated_issue_id": f.correlated_issue_id,
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-osint-hub-ingest",
                        "informationUri": "https://github.com/hamidaliyev091/ai_osint_hub",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "automationDetails": {
                    "id": eng.id,
                    "guid": eng.id,
                },
                "results": results,
            }
        ],
    }


def export_markdown(store: EngagementStore, engagement_id: str) -> str:
    """Export an auditable Markdown engagement summary."""
    eng = store.get_engagement(engagement_id)
    if eng is None:
        raise LookupError(f"Engagement not found: {engagement_id}")

    runs = store.list_scan_runs(engagement_id)
    assets = store.list_assets(engagement_id)
    services = store.list_services(engagement_id)
    issues = store.list_correlated_issues(engagement_id)
    findings = store.list_findings(engagement_id)
    quarantine = store.list_out_of_scope(engagement_id)

    lines = [
        f"# Pentest Engagement Ledger: {eng.client_name}",
        "",
        f"- **Engagement ID:** `{eng.id}`",
        f"- **RoE Reference:** `{eng.roe_reference or 'N/A'}`",
        f"- **Window:** `{eng.start_date or 'N/A'}` to `{eng.end_date or 'N/A'}` (retention: {eng.retention_days} days)",
        f"- **Assets:** {len(assets)} | **Services:** {len(services)} | **Correlated Issues:** {len(issues)} | **Findings:** {len(findings)} | **Quarantined Out-of-Scope:** {len(quarantine)}",
        "",
        "## Scan Provenance",
        "",
        "| Run ID | Scanner | Truncated | Parsed | Malformed | Banners Skipped | Quarantined | SHA-256 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in runs:
        lines.append(
            f"| `{r.id}` | `{r.scanner.value}` | `{r.truncated}` | {r.parsed_records} | "
            f"{r.malformed_lines} | {r.banner_lines_skipped} | {r.quarantined_out_of_scope} | `{r.artifact_sha256[:16]}...` |"
        )

    lines.extend([
        "",
        "## Correlated Issues",
        "",
    ])
    if not issues:
        lines.append("_No correlated cross-tool issues recorded._")
    else:
        for iss in issues:
            lines.append(
                f"- **[{iss.effective_severity.value} / {iss.effective_confidence.value}]** "
                f"{iss.title} (`{iss.correlation_key}`, findings={len(iss.finding_ids)}, manual_override={iss.manual_override})"
            )

    lines.extend([
        "",
        "## Deduplicated Findings",
        "",
        "| ID | Tool | Severity | Confidence | Status | Title | CVEs |",
        "|---|---|---|---|---|---|---|",
    ])
    for f in findings:
        cves = ", ".join(f.cve_ids) if f.cve_ids else "-"
        lines.append(
            f"| `{f.id}` | `{f.tool.value}` | `{f.severity.value}` | `{f.confidence.value}` | "
            f"`{f.status.value}` | {f.title} | {cves} |"
        )

    lines.extend([
        "",
        "## Out-of-Scope Quarantine",
        "",
        f"Total quarantined observations: **{len(quarantine)}**",
        "",
    ])
    for obs in quarantine[:50]:
        lines.append(f"- `{obs.scanner.value}` `{obs.raw_target}` -> `{obs.reason.value}`")

    return "\n".join(lines) + "\n"


def export_ghostwriter_graphql(store: EngagementStore, engagement_id: str) -> dict[str, Any]:
    """Build a deterministic SpecterOps Ghostwriter Hasura GraphQL mutation payload."""
    eng = store.get_engagement(engagement_id)
    if eng is None:
        raise LookupError(f"Engagement not found: {engagement_id}")

    assets = {a.id: a for a in store.list_assets(engagement_id)}
    findings = store.list_findings(engagement_id)
    issues = {iss.id: iss for iss in store.list_correlated_issues(engagement_id)}

    objects: list[dict[str, Any]] = []
    for f in findings:
        asset = assets.get(f.asset_id)
        issue = issues.get(f.correlated_issue_id or "")
        ev_rows = store.list_finding_evidence(f.id)
        evidence_text = "\n\n".join(
            part
            for ev in ev_rows
            for part in (ev.raw_summary, ev.redacted_curl, ev.redacted_request)
            if part
        )
        affected = asset.canonical_key if asset else f.asset_id
        if f.matched_url:
            affected = f"{affected} ({f.matched_url})"
        objects.append({
            "title": issue.title if issue else f.title,
            "severity": (issue.effective_severity.value if issue else f.severity.value).title(),
            "affectedEntities": affected,
            "description": (
                f"Scanner: {f.tool.value} | Confidence: "
                f"{(issue.effective_confidence.value if issue else f.confidence.value)} | "
                f"Status: {f.status.value} | Fingerprint: {f.fingerprint_sha256}"
            ),
            "impact": f"CVEs: {', '.join(f.cve_ids) if f.cve_ids else 'None'} | CVSS: {f.cvss_score or 'N/A'}",
            "replication_steps": evidence_text[:4000],
            "references": ", ".join(f.cve_ids + f.cwe_ids),
        })

    return {
        "engagement_id": eng.id,
        "client_name": eng.client_name,
        "roe_reference": eng.roe_reference,
        "graphql_mutation": (
            "mutation InsertReportedFindings($objects: [reportedFinding_insert_input!]!) "
            "{ insert_reportedFinding(objects: $objects) { affected_rows returning { id title } } }"
        ),
        "variables": {"objects": objects},
    }
