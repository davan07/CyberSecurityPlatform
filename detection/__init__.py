"""Shared detection primitives and unified analysis orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Iterable, Sequence


@dataclass(frozen=True)
class DetectionRule:
    """Declarative regex/pattern rule used across detection modules."""

    rule_id: str
    pattern: re.Pattern[str]
    weight: int
    indicator: str
    recommendation: str
    category: str


@dataclass
class MatchedIndicator:
    """Single matched warning sign with its evidence snippet."""

    rule_id: str
    category: str
    indicator: str
    recommendation: str
    weight: int
    evidence: str


@dataclass
class ModuleResult:
    """Structured analysis result produced by an individual detection module."""

    module_id: str
    title: str
    score: int
    risk_level: str
    summary: str
    indicators: list[MatchedIndicator] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    safety_notes: list[str] = field(default_factory=list)


def classify_risk(score: int) -> str:
    """Map a 0-100 risk score to a human-readable risk level."""
    if score >= 60:
        return "High Risk"
    if score >= 30:
        return "Medium Risk"
    return "Low Risk"


def risk_badge_slug(risk_level: str) -> str:
    """Return a CSS-friendly slug for a risk level."""
    if risk_level == "High Risk":
        return "high"
    if risk_level == "Medium Risk":
        return "medium"
    return "low"


def evaluate_rules(
    text: str,
    rules: Sequence[DetectionRule],
    *,
    max_score: int = 100,
) -> tuple[int, list[MatchedIndicator], list[str]]:
    """Evaluate compiled regex rules against text and return (score, indicators, recommendations)."""
    if not text or not text.strip():
        return 0, [], []

    raw_score = 0
    indicators: list[MatchedIndicator] = []
    seen_recommendations: dict[str, None] = {}

    for rule in rules:
        match = rule.pattern.search(text)
        if not match:
            continue

        raw_score += rule.weight
        snippet = match.group(0).strip()
        if len(snippet) > 80:
            snippet = f"{snippet[:77]}..."

        indicators.append(
            MatchedIndicator(
                rule_id=rule.rule_id,
                category=rule.category,
                indicator=rule.indicator,
                recommendation=rule.recommendation,
                weight=rule.weight,
                evidence=snippet,
            )
        )
        seen_recommendations.setdefault(rule.recommendation, None)

    capped_score = min(max_score, raw_score)
    return capped_score, indicators, list(seen_recommendations.keys())


def merge_unique_strings(groups: Iterable[Iterable[str]]) -> list[str]:
    """Preserve insertion order while deduplicating recommendation strings."""
    ordered: dict[str, None] = {}
    for group in groups:
        for item in group:
            if item:
                ordered.setdefault(item, None)
    return list(ordered.keys())
