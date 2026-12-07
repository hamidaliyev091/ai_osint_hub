"""Deterministic YAML attack-path correlation engine (Stage 3)."""

from hub.correlation.engine import (
    CorrelatedFinding,
    CorrelationRule,
    MatchClause,
    RuleMatchSpec,
    evaluate_correlation,
    load_rules,
)

__all__ = [
    "CorrelatedFinding",
    "CorrelationRule",
    "MatchClause",
    "RuleMatchSpec",
    "evaluate_correlation",
    "load_rules",
]
