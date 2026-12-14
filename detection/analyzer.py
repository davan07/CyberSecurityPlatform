"""Unified analysis pipeline combining all four cybersecurity awareness modules."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from . import ModuleResult, classify_risk, merge_unique_strings, risk_badge_slug
from .apk_awareness import analyze_apk_awareness
from .digital_arrest import analyze_digital_arrest
from .phishing import analyze_phishing_message
from .url_checker import analyze_urls, extract_urls


@dataclass
class AnalysisReport:
    """Complete analysis output returned to templates and JSON API clients."""

    submitted_text: str
    submitted_url: str
    analyzed_urls: list[str]
    overall_score: int
    overall_risk_level: str
    risk_slug: str
    indicators: list[dict[str, object]]
    recommendations: list[str]
    modules: list[ModuleResult]
    url_breakdowns: list[dict[str, object]]
    disclaimer: str

    def to_dict(self) -> dict[str, object]:
        """Serialize report for JSON API consumers."""
        return {
            "submitted_text": self.submitted_text,
            "submitted_url": self.submitted_url,
            "analyzed_urls": self.analyzed_urls,
            "overall_score": self.overall_score,
            "overall_risk_level": self.overall_risk_level,
            "risk_slug": self.risk_slug,
            "indicators": self.indicators,
            "recommendations": self.recommendations,
            "modules": [asdict(module) for module in self.modules],
            "url_breakdowns": self.url_breakdowns,
            "disclaimer": self.disclaimer,
        }


def analyze_submission(
    message_text: str = "",
    url_text: str = "",
    focus_module: str = "all",
) -> AnalysisReport:
    """Run rule-based analysis across phishing, URL, digital arrest, and APK modules."""
    clean_text = (message_text or "").strip()
    clean_url = (url_text or "").strip()

    extracted_urls = extract_urls(clean_text, clean_url)

    phishing_result = analyze_phishing_message(clean_text)
    url_result, url_breakdowns = analyze_urls(extracted_urls)
    digital_arrest_result = analyze_digital_arrest(clean_text)
    apk_result = analyze_apk_awareness(clean_text, extracted_urls)

    all_modules = [
        phishing_result,
        url_result,
        digital_arrest_result,
        apk_result,
    ]

    if focus_module and focus_module != "all":
        selected_modules = [m for m in all_modules if m.module_id == focus_module]
        active_modules = selected_modules if selected_modules else all_modules
    else:
        active_modules = all_modules

    scores = sorted((m.score for m in active_modules), reverse=True)
    if scores and scores[0] > 0:
        primary = scores[0]
        corroborating = sum(scores[1:])
        overall_score = min(100, primary + int(round(corroborating * 0.25)))
    else:
        overall_score = 0

    overall_risk = classify_risk(overall_score)

    combined_indicators: list[dict[str, object]] = []
    for module in active_modules:
        for ind in module.indicators:
            combined_indicators.append(
                {
                    "module_id": module.module_id,
                    "module_title": module.title,
                    "category": ind.category,
                    "indicator": ind.indicator,
                    "evidence": ind.evidence,
                    "weight": ind.weight,
                }
            )

    recommendations = merge_unique_strings(m.recommendations for m in active_modules)
    if not recommendations:
        recommendations = [
            "No predefined scam patterns were triggered, but a low rule-based score does not guarantee safety.",
            "Still avoid sharing OTPs, passwords, or money with unverified senders and check official channels directly.",
        ]

    return AnalysisReport(
        submitted_text=clean_text,
        submitted_url=clean_url,
        analyzed_urls=extracted_urls,
        overall_score=overall_score,
        overall_risk_level=overall_risk,
        risk_slug=risk_badge_slug(overall_risk),
        indicators=combined_indicators,
        recommendations=recommendations,
        modules=all_modules,
        url_breakdowns=url_breakdowns,
        disclaimer=(
            "Illustrative rule-based risk score, not a verified threat assessment. "
            "This tool detects predefined text and URL patterns only and cannot scan APK binaries or prove a website is safe."
        ),
    )
