"""Pure YAML-driven deterministic correlation engine (zero eval, cited artifacts only)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field

from hub.erkg.confidence import assess, unique_sources
from hub.erkg.store import ERKGStore
from hub.models import (
    Claim,
    ClaimSource,
    Entity,
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    short_id,
)

__all__ = [
    "MatchClause",
    "RuleMatchSpec",
    "CorrelationRule",
    "CorrelatedFinding",
    "load_rules",
    "evaluate_correlation",
]

BUILTIN_RULES_DIR = Path(__file__).resolve().parent / "rules"

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_EXCLUDED_CLAIM_STATUSES = frozenset({
    EpistemicStatus.HYPOTHESIS,
    EpistemicStatus.COLLECTION_FAILURE,
})


class MatchClause(BaseModel):
    """Single conjunctive predicate clause over an ERKG entity and its cited claims."""

    model_config = ConfigDict(extra="forbid")

    entity_types: list[EntityType] = Field(default_factory=list)
    attr_equals: dict[str, str] = Field(default_factory=dict)
    attr_not_equals: dict[str, str] = Field(default_factory=dict)
    attr_gte: dict[str, float] = Field(default_factory=dict)
    attr_present: list[str] = Field(default_factory=list)
    attr_contains_any: dict[str, list[str]] = Field(default_factory=dict)
    value_regex_any: list[str] = Field(default_factory=list)
    source_tools: list[str] = Field(default_factory=list)
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class RuleMatchSpec(BaseModel):
    """Declarative match dispatcher supporting 5 deterministic correlation families."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "entity_match",
        "multi_upstream_flag",
        "shared_attribute_cluster",
        "co_occurring_posture",
        "unresolved_contradiction",
    ]
    any_of: list[MatchClause] = Field(default_factory=list)
    aggregate: bool = False
    entity_types: list[EntityType] = Field(default_factory=list)
    attribute_key: str = ""
    attribute_value: str = ""
    attribute_keys: list[str] = Field(default_factory=list)
    min_distinct_upstreams: int = Field(default=2, ge=2)
    min_entities: int = Field(default=2, ge=2)
    primary_entity_types: list[EntityType] = Field(default_factory=list)
    attr_contains_any: dict[str, list[str]] = Field(default_factory=dict)
    co_occurring_entity_type: Optional[EntityType] = None
    min_co_occurring: int = Field(default=1, ge=1)
    min_confidence: float = Field(default=0.75, ge=0.0, le=1.0)


class CorrelationRule(BaseModel):
    """One validated YAML correlation rule."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0.0"
    rule_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    risk_score: float = Field(default=5.0, ge=0.0, le=10.0)
    attack_path: list[str] = Field(default_factory=list)
    remediation: str
    match: RuleMatchSpec


class CorrelatedFinding(BaseModel):
    """Prioritized attack-path finding citing >= 1 immutable EvidenceArtifact."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    risk_score: float
    epistemic_status: str
    matched_entity_ids: list[str]
    cited_artifact_ids: list[str]
    attack_path: list[str]
    remediation: str
    evidence_summary: str


def _literal_to_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        text = val.strip()
        if (text.startswith('"') and text.endswith('"')) or text in {"true", "false"}:
            try:
                decoded = json.loads(text)
                return _literal_to_text(decoded)
            except ValueError:
                pass
        return text
    return json.dumps(val, ensure_ascii=False)


def load_rules(rules_dir: Optional[str | Path] = None) -> list[CorrelationRule]:
    """Load built-in YAML rules plus any additional ``*.yaml`` / ``*.yml`` rules from ``rules_dir``."""
    dirs: list[Path] = []
    if BUILTIN_RULES_DIR.is_dir():
        dirs.append(BUILTIN_RULES_DIR)
    if rules_dir is not None:
        extra = Path(rules_dir).expanduser().resolve()
        if not extra.is_dir():
            raise FileNotFoundError(f"Correlation rules directory not found: {extra}")
        if extra != BUILTIN_RULES_DIR.resolve():
            dirs.append(extra)

    loaded_by_id: dict[str, CorrelationRule] = {}
    for folder in dirs:
        files = sorted(
            [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}],
            key=lambda p: p.name,
        )
        for path in files:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"Rule file {path} must deserialize to a YAML mapping")
            rule = CorrelationRule.model_validate(data)
            loaded_by_id[rule.rule_id] = rule
    return list(loaded_by_id.values())


class _CaseIndex:
    def __init__(self, store: ERKGStore, target_id: str) -> None:
        self.target_id = target_id
        self.entities = {e.entity_id: e for e in store.list_entities(target_id)}
        self.artifacts: dict[str, EvidenceArtifact] = {
            a.artifact_id: a for a in store.list_artifacts(target_id)
        }
        self.claims = store.list_claims(target_id)
        self.contradictions = store.list_contradictions(target_id)
        self.sources_by_claim: dict[str, list[ClaimSource]] = {
            c.claim_id: store.get_claim_sources(c.claim_id) for c in self.claims
        }
        self.claims_by_subject: dict[str, list[Claim]] = {eid: [] for eid in self.entities}
        self.claims_touching_entity: dict[str, list[Claim]] = {eid: [] for eid in self.entities}
        for c in self.claims:
            if c.subject_id in self.claims_by_subject:
                self.claims_by_subject[c.subject_id].append(c)
                self.claims_touching_entity[c.subject_id].append(c)
            if c.object_id and c.object_id in self.claims_touching_entity:
                self.claims_touching_entity[c.object_id].append(c)

    def active_claims(self, entity_id: str, *, include_object_links: bool = False) -> list[Claim]:
        pool = (
            self.claims_touching_entity.get(entity_id, [])
            if include_object_links
            else self.claims_by_subject.get(entity_id, [])
        )
        return [
            c
            for c in pool
            if c.status not in _EXCLUDED_CLAIM_STATUSES and c.status != EpistemicStatus.CONTRADICTED
        ]

    def entity_attributes(self, entity_id: str) -> dict[str, list[str]]:
        attrs: dict[str, list[str]] = {}
        ent = self.entities.get(entity_id)
        if ent is not None and isinstance(ent.metadata, dict):
            for k, v in ent.metadata.items():
                if v is not None and str(v).strip():
                    attrs.setdefault(str(k).strip().lower(), []).append(_literal_to_text(v))
        for claim in self.active_claims(entity_id):
            if claim.predicate.startswith("HAS_ATTRIBUTE:") and claim.object_literal is not None:
                key = claim.predicate.split(":", 1)[1].strip().lower()
                text = _literal_to_text(claim.object_literal)
                if text:
                    bucket = attrs.setdefault(key, [])
                    if text not in bucket:
                        bucket.append(text)
        return attrs

    def entity_artifacts(self, entity_id: str) -> list[str]:
        seen: list[str] = []
        for claim in self.active_claims(entity_id, include_object_links=True):
            for aid in claim.artifact_ids:
                if aid and aid in self.artifacts and aid not in seen:
                    seen.append(aid)
        ent = self.entities.get(entity_id)
        if ent and ent.created_by_artifact and ent.created_by_artifact in self.artifacts:
            if ent.created_by_artifact not in seen and self.active_claims(entity_id, include_object_links=True):
                seen.append(ent.created_by_artifact)
        return seen

    def entity_source_tools(self, entity_id: str) -> set[str]:
        tools: set[str] = set()
        for aid in self.entity_artifacts(entity_id):
            tools.add(self.artifacts[aid].source_tool.lower())
        for claim in self.active_claims(entity_id, include_object_links=True):
            for src in self.sources_by_claim.get(claim.claim_id, []):
                tools.add(src.source_tool.lower())
        return tools

    def entity_epistemic(self, entity_id: str) -> tuple[str, float]:
        claims = self.active_claims(entity_id, include_object_links=True)
        if not claims:
            return EpistemicStatus.HYPOTHESIS.value, 0.0
        sources: list[ClaimSource] = []
        for c in claims:
            sources.extend(self.sources_by_claim.get(c.claim_id, []))
        distinct = len(unique_sources(sources))
        best_conf = max(c.confidence for c in claims)
        if any(c.status == EpistemicStatus.CONFIRMED for c in claims):
            return EpistemicStatus.CONFIRMED.value, best_conf
        if distinct >= 2 or any(c.status == EpistemicStatus.CORROBORATED for c in claims):
            return EpistemicStatus.CORROBORATED.value, best_conf
        return EpistemicStatus.SINGLE_SOURCE_LEAD.value, best_conf


def _clause_matches(idx: _CaseIndex, entity: Entity, clause: MatchClause) -> bool:
    if clause.entity_types and entity.type not in clause.entity_types:
        return False
    claims = idx.active_claims(entity.entity_id, include_object_links=True)
    if not claims:
        return False
    max_conf = max(c.confidence for c in claims)
    if max_conf < clause.min_confidence:
        return False
    if clause.source_tools:
        tools = idx.entity_source_tools(entity.entity_id)
        if not ({t.lower() for t in clause.source_tools} & tools):
            return False

    attrs = idx.entity_attributes(entity.entity_id)

    for k, expected in clause.attr_equals.items():
        vals = [v.lower() for v in attrs.get(k.strip().lower(), [])]
        if str(expected).strip().lower() not in vals:
            return False

    for k, forbidden in clause.attr_not_equals.items():
        vals = [v.lower() for v in attrs.get(k.strip().lower(), [])]
        if str(forbidden).strip().lower() in vals:
            return False

    for k, threshold in clause.attr_gte.items():
        vals = attrs.get(k.strip().lower(), [])
        parsed_ok = False
        for v in vals:
            try:
                if float(v) >= float(threshold):
                    parsed_ok = True
                    break
            except ValueError:
                continue
        if not parsed_ok:
            return False

    for k in clause.attr_present:
        if not attrs.get(k.strip().lower()):
            return False

    for k, needles in clause.attr_contains_any.items():
        vals = attrs.get(k.strip().lower(), [])
        hay = " ".join(vals).lower()
        if not any(n.lower() in hay for n in needles):
            return False

    if clause.value_regex_any:
        val_text = entity.canonical_value
        if not any(re.search(pat, val_text) for pat in clause.value_regex_any):
            return False

    return True


def _eval_entity_match(idx: _CaseIndex, rule: CorrelationRule) -> list[CorrelatedFinding]:
    matched: list[Entity] = []
    for eid in sorted(idx.entities):
        ent = idx.entities[eid]
        if rule.match.any_of and not any(_clause_matches(idx, ent, cl) for cl in rule.match.any_of):
            continue
        if not rule.match.any_of:
            continue
        if not idx.entity_artifacts(eid):
            continue
        matched.append(ent)

    if not matched:
        return []

    findings: list[CorrelatedFinding] = []
    if rule.match.aggregate:
        eids = [e.entity_id for e in matched]
        aids: list[str] = []
        for eid in eids:
            for aid in idx.entity_artifacts(eid):
                if aid not in aids:
                    aids.append(aid)
        if not aids:
            return []
        sample_vals = ", ".join(e.canonical_value for e in matched[:4])
        findings.append(
            CorrelatedFinding(
                finding_id=short_id("find", idx.target_id, rule.rule_id, *eids[:5]),
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                risk_score=rule.risk_score,
                epistemic_status=idx.entity_epistemic(eids[0])[0],
                matched_entity_ids=eids,
                cited_artifact_ids=aids,
                attack_path=list(rule.attack_path),
                remediation=rule.remediation,
                evidence_summary=f"{len(matched)} matching entity(ies): {sample_vals}",
            )
        )
        return findings

    for ent in matched:
        aids = idx.entity_artifacts(ent.entity_id)
        if not aids:
            continue
        status_str, _conf = idx.entity_epistemic(ent.entity_id)
        findings.append(
            CorrelatedFinding(
                finding_id=short_id("find", idx.target_id, rule.rule_id, ent.entity_id),
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                risk_score=rule.risk_score,
                epistemic_status=status_str,
                matched_entity_ids=[ent.entity_id],
                cited_artifact_ids=aids,
                attack_path=list(rule.attack_path),
                remediation=rule.remediation,
                evidence_summary=f"{ent.type.value}: {ent.canonical_value}",
            )
        )
    return findings


def _eval_multi_upstream(idx: _CaseIndex, rule: CorrelationRule) -> list[CorrelatedFinding]:
    spec = rule.match
    pred = f"HAS_ATTRIBUTE:{spec.attribute_key.strip().lower()}"
    expected_val = spec.attribute_value.strip().lower()
    findings: list[CorrelatedFinding] = []

    for eid in sorted(idx.entities):
        ent = idx.entities[eid]
        if spec.entity_types and ent.type not in spec.entity_types:
            continue
        sources: list[ClaimSource] = []
        aids: list[str] = []
        for claim in idx.active_claims(eid):
            if claim.predicate.lower() != pred.lower():
                continue
            if _literal_to_text(claim.object_literal).lower() != expected_val:
                continue
            claim_srcs = idx.sources_by_claim.get(claim.claim_id, [])
            if claim_srcs:
                sources.extend(claim_srcs)
            for aid in claim.artifact_ids:
                if aid in idx.artifacts and aid not in aids:
                    aids.append(aid)
                    if not claim_srcs:
                        sources.append(
                            ClaimSource(
                                source_tool=idx.artifacts[aid].source_tool,
                                upstream_origin=idx.artifacts[aid].source_tool,
                                artifact_id=aid,
                                reliability=0.75,
                                direct=True,
                            )
                        )
        origins = unique_sources(sources)
        if len(origins) >= spec.min_distinct_upstreams and aids:
            findings.append(
                CorrelatedFinding(
                    finding_id=short_id("find", idx.target_id, rule.rule_id, eid),
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    risk_score=rule.risk_score,
                    epistemic_status=EpistemicStatus.CORROBORATED.value,
                    matched_entity_ids=[eid],
                    cited_artifact_ids=aids,
                    attack_path=list(rule.attack_path),
                    remediation=rule.remediation,
                    evidence_summary=(
                        f"{ent.canonical_value} flagged by {len(origins)} distinct upstreams "
                        f"({', '.join(sorted(origins.keys()))})"
                    ),
                )
            )
    return findings


def _eval_shared_cluster(idx: _CaseIndex, rule: CorrelationRule) -> list[CorrelatedFinding]:
    spec = rule.match
    keys = {k.strip().lower() for k in spec.attribute_keys if k.strip()}
    clusters: dict[tuple[str, str], list[str]] = {}

    for eid in sorted(idx.entities):
        ent = idx.entities[eid]
        if spec.entity_types and ent.type not in spec.entity_types:
            continue
        if not idx.entity_artifacts(eid):
            continue
        attrs = idx.entity_attributes(eid)
        for key in sorted(keys):
            for val in attrs.get(key, []):
                norm = val.strip()
                if not norm or norm.lower() in {"none", "false", "unknown", "-"}:
                    continue
                bucket = clusters.setdefault((key, norm.lower()), [])
                if eid not in bucket:
                    bucket.append(eid)

    findings: list[CorrelatedFinding] = []
    for (attr_key, attr_val), eids in sorted(clusters.items()):
        if len(eids) < spec.min_entities:
            continue
        aids: list[str] = []
        for eid in eids:
            for aid in idx.entity_artifacts(eid):
                if aid not in aids:
                    aids.append(aid)
        if not aids:
            continue
        vals = ", ".join(idx.entities[eid].canonical_value for eid in eids[:5])
        findings.append(
            CorrelatedFinding(
                finding_id=short_id("find", idx.target_id, rule.rule_id, attr_key, attr_val),
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                risk_score=rule.risk_score,
                epistemic_status=idx.entity_epistemic(eids[0])[0],
                matched_entity_ids=sorted(eids),
                cited_artifact_ids=aids,
                attack_path=list(rule.attack_path),
                remediation=rule.remediation,
                evidence_summary=f"Shared {attr_key}={attr_val} across {len(eids)} entities ({vals})",
            )
        )
    return findings


def _eval_co_occurring_posture(idx: _CaseIndex, rule: CorrelationRule) -> list[CorrelatedFinding]:
    spec = rule.match
    prim_types = set(spec.primary_entity_types or [EntityType.DOMAIN])
    co_type = spec.co_occurring_entity_type or EntityType.EMAIL
    co_entities = [
        e for e in idx.entities.values()
        if e.type == co_type and idx.entity_artifacts(e.entity_id)
    ]
    if len(co_entities) < spec.min_co_occurring:
        return []

    findings: list[CorrelatedFinding] = []
    for eid in sorted(idx.entities):
        ent = idx.entities[eid]
        if ent.type not in prim_types:
            continue
        attrs = idx.entity_attributes(eid)
        aids = idx.entity_artifacts(eid)
        if not aids:
            continue

        hay_by_key: dict[str, str] = {k: " ".join(v).lower() for k, v in attrs.items()}

        posture_hit = False
        for k, needles in spec.attr_contains_any.items():
            hay = hay_by_key.get(k.strip().lower(), "")
            if any(n.lower() in hay for n in needles):
                posture_hit = True
                break
        if not posture_hit:
            continue

        matched_co = [
            ce
            for ce in co_entities
            if (
                ent.type != EntityType.DOMAIN
                or "@" + ent.canonical_value.lower() in ce.canonical_value.lower()
                or ent.canonical_value.lower() in ce.canonical_value.lower()
            )
        ] or co_entities
        if len(matched_co) < spec.min_co_occurring:
            continue

        all_eids = sorted({eid, *(c.entity_id for c in matched_co)})
        all_aids = list(aids)
        for ce in matched_co:
            for aid in idx.entity_artifacts(ce.entity_id):
                if aid not in all_aids:
                    all_aids.append(aid)
        if not all_aids:
            continue

        findings.append(
            CorrelatedFinding(
                finding_id=short_id("find", idx.target_id, rule.rule_id, eid),
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                risk_score=rule.risk_score,
                epistemic_status=idx.entity_epistemic(eid)[0],
                matched_entity_ids=all_eids,
                cited_artifact_ids=all_aids,
                attack_path=list(rule.attack_path),
                remediation=rule.remediation,
                evidence_summary=(
                    f"{ent.canonical_value} weak mail posture co-occurring with "
                    f"{len(matched_co)} exposed {co_type.value}(s)"
                ),
            )
        )
    return findings


def _eval_unresolved_contradictions(idx: _CaseIndex, rule: CorrelationRule) -> list[CorrelatedFinding]:
    claims_map = {c.claim_id: c for c in idx.claims}
    findings: list[CorrelatedFinding] = []
    for con in idx.contradictions:
        if con.resolved:
            continue
        ca = claims_map.get(con.claim_a)
        cb = claims_map.get(con.claim_b)
        sources_a = idx.sources_by_claim.get(con.claim_a, [])
        sources_b = idx.sources_by_claim.get(con.claim_b, [])
        pre_conf_a = assess(sources_a, contradicted=False)[1] if sources_a else (ca.confidence if ca else 0.0)
        pre_conf_b = assess(sources_b, contradicted=False)[1] if sources_b else (cb.confidence if cb else 0.0)
        max_rel = max((s.reliability for s in [*sources_a, *sources_b]), default=0.0)
        max_conf = max(
            ca.confidence if ca else 0.0,
            cb.confidence if cb else 0.0,
            pre_conf_a,
            pre_conf_b,
            max_rel,
        )
        if max_conf < rule.match.min_confidence:
            continue
        aids: list[str] = []
        for aid in [*(ca.artifact_ids if ca else []), *(cb.artifact_ids if cb else [])]:
            if aid in idx.artifacts and aid not in aids:
                aids.append(aid)
        if not aids:
            continue
        subj = idx.entities.get(con.subject_id)
        subj_label = subj.canonical_value if subj else con.subject_id
        findings.append(
            CorrelatedFinding(
                finding_id=short_id("find", idx.target_id, rule.rule_id, con.contradiction_id),
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                risk_score=rule.risk_score,
                epistemic_status=EpistemicStatus.CONTRADICTED.value,
                matched_entity_ids=[con.subject_id] if con.subject_id in idx.entities else [],
                cited_artifact_ids=aids,
                attack_path=list(rule.attack_path),
                remediation=rule.remediation,
                evidence_summary=(
                    f"Unresolved contradiction {con.contradiction_id} on {subj_label} "
                    f"({con.predicate}, max_conf={max_conf:.2f})"
                ),
            )
        )
    return findings


def evaluate_correlation(
    store: ERKGStore,
    target_id: str,
    *,
    rules_dir: Optional[str | Path] = None,
) -> list[CorrelatedFinding]:
    """Evaluate all loaded YAML correlation rules deterministically over an ERKG case."""
    rules = load_rules(rules_dir=rules_dir)
    if not rules:
        return []
    idx = _CaseIndex(store, target_id)
    findings: list[CorrelatedFinding] = []
    for rule in rules:
        kind = rule.match.kind
        if kind == "entity_match":
            findings.extend(_eval_entity_match(idx, rule))
        elif kind == "multi_upstream_flag":
            findings.extend(_eval_multi_upstream(idx, rule))
        elif kind == "shared_attribute_cluster":
            findings.extend(_eval_shared_cluster(idx, rule))
        elif kind == "co_occurring_posture":
            findings.extend(_eval_co_occurring_posture(idx, rule))
        elif kind == "unresolved_contradiction":
            findings.extend(_eval_unresolved_contradictions(idx, rule))

    # Enforce strict citation invariant and deterministic priority sort.
    valid_findings = [f for f in findings if f.cited_artifact_ids]
    valid_findings.sort(
        key=lambda f: (
            -float(f.risk_score),
            _SEVERITY_RANK.get(f.severity, 9),
            f.rule_id,
            f.finding_id,
        )
    )
    return valid_findings
