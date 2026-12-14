"""Module 3: Digital Arrest Scam Awareness and rule-based threat warning."""

from __future__ import annotations

import re

from . import DetectionRule, ModuleResult, classify_risk, evaluate_rules

DIGITAL_ARREST_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="da_agency_impersonation",
        pattern=re.compile(
            r"\b(cbi|central\s+bureau\s+of\s+investigation|cyber\s*(?:crime|cell|police)|"
            r"crime\s+branch|ncb|narcotics\s+control|enforcement\s+directorate|\bed\b|"
            r"trai|customs\s+(?:officer|department)|income\s+tax\s+(?:officer|department)|"
            r"police\s+(?:station|officer|commissioner|headquarters)|"
            r"(?:supreme|high)\s+court|rbi\s+(?:official|officer|clearance))\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Law enforcement or government agency impersonation detected.",
        recommendation="Hang up immediately. Police, CBI, ED, TRAI, and courts do not initiate investigations or demand payments over WhatsApp, Skype, or phone calls.",
        category="Authority Impersonation",
    ),
    DetectionRule(
        rule_id="da_arrest_intimidation",
        pattern=re.compile(
            r"\b(digital\s+arrest|under\s+(?:digital\s+)?arrest|arrest\s+warrant|"
            r"non-?bailable\s+warrant|fir\s+(?:registered|filed)|money\s+laundering|"
            r"illegal\s+(?:parcel|package)|drugs\s+found|hawala|"
            r"aadhaar\s+(?:misused|linked\s+to\s+crime)|"
            r"(?:sim|mobile\s+number)\s+will\s+be\s+(?:blocked|disconnected)\s+in\s+\d+)\b",
            re.IGNORECASE,
        ),
        weight=35,
        indicator="Digital arrest or fabricated legal threat detected.",
        recommendation="There is no legal concept of 'digital arrest'. Scammers use fabricated warrants, parcel alerts, and FIR threats to trigger panic.",
        category="Legal Intimidation",
    ),
    DetectionRule(
        rule_id="da_coercive_video_isolation",
        pattern=re.compile(
            r"\b(stay\s+on\s+(?:the\s+)?(?:video\s+)?call|do\s+not\s+(?:disconnect|hang\s+up|cut\s+the\s+call)|"
            r"do\s+not\s+(?:tell|inform)\s+anyone|keep\s+(?:your\s+)?camera\s+on|"
            r"skype\s+(?:interrogation|statement|verification)|"
            r"whatsapp\s+video\s+(?:call|interrogation|statement)|"
            r"virtual\s+(?:court|interrogation|hearing))\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Forced video-call isolation or secrecy tactic detected.",
        recommendation="Refuse commands to stay on camera or stay silent. Speak with a trusted family member and disconnect immediately.",
        category="Isolation & Coercion",
    ),
    DetectionRule(
        rule_id="da_financial_clearance",
        pattern=re.compile(
            r"\b(transfer\s+(?:money|funds|amount)\s+(?:for|to)\s+(?:verification|clearance|rbi|safe\s+account)|"
            r"security\s+deposit|rbi\s+(?:verification|safe)\s+account|"
            r"bail\s+(?:amount|money)|settlement\s+(?:fee|amount)|"
            r"freeze\s+(?:your\s+)?(?:bank\s+)?account\s+unless\s+you\s+pay)\b",
            re.IGNORECASE,
        ),
        weight=30,
        indicator="Demand for money or 'verification transfer' detected.",
        recommendation="Never transfer money to any 'RBI verification', 'safe custody', or 'clearance' account. Official agencies never verify innocence through bank transfers.",
        category="Financial Extortion",
    ),
)

DIGITAL_ARREST_SAFETY_INSTRUCTIONS = [
    "No law enforcement agency in India conducts 'digital arrests' or interrogations over WhatsApp or Skype.",
    "Never transfer money for 'account verification', 'bail', or 'RBI clearance'.",
    "Disconnect the call, preserve screenshots/caller numbers, and verify independently with local police.",
    "Report suspected digital arrest or cyber extortion calls to the National Cyber Crime Helpline (1930) or cybercrime.gov.in.",
]


def analyze_digital_arrest(text: str) -> ModuleResult:
    """Analyze text for Digital Arrest scam impersonation, intimidation, and extortion language."""
    score, indicators, recommendations = evaluate_rules(text, DIGITAL_ARREST_RULES)
    risk_level = classify_risk(score)

    if indicators:
        summary = (
            f"Detected {len(indicators)} Digital Arrest scam indicator(s) "
            f"(rule-based score: {score}/100)."
        )
    else:
        summary = (
            "No Digital Arrest scam patterns matched in the submitted text. "
            "Stay alert if anyone threatens arrest or demands secrecy on a video call."
        )

    return ModuleResult(
        module_id="digital_arrest",
        title="Digital Arrest Scam Awareness",
        score=score,
        risk_level=risk_level,
        summary=summary,
        indicators=indicators,
        recommendations=recommendations,
        safety_notes=DIGITAL_ARREST_SAFETY_INSTRUCTIONS,
    )
