"""Module 1: Phishing Message Detector for SMS, WhatsApp, and email lures."""

from __future__ import annotations

import re

from . import DetectionRule, ModuleResult, classify_risk, evaluate_rules

PHISHING_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="phish_urgent_language",
        pattern=re.compile(
            r"\b(immediately|urgent(?:ly)?|today(?:\s+only)?|within\s+\d+\s+(?:hours?|hrs?|minutes?)|"
            r"act\s+now|last\s+(?:warning|chance|notice)|final\s+(?:warning|reminder|notice)|"
            r"expire[sd]?\s+(?:soon|today)|asap)\b",
            re.IGNORECASE,
        ),
        weight=20,
        indicator="Urgent language detected.",
        recommendation="Pause and resist artificial deadlines—legitimate banks and services rarely demand instant action via SMS or WhatsApp.",
        category="Urgency & Pressure",
    ),
    DetectionRule(
        rule_id="phish_account_threat",
        pattern=re.compile(
            r"\b(account\s+(?:will\s+be\s+|has\s+been\s+|is\s+)?(?:blocked|suspended|deactivated|frozen|restricted|closed|terminated)|"
            r"card\s+(?:will\s+be\s+)?(?:blocked|suspended|deactivated)|"
            r"(?:electricity|power|gas|sim|mobile\s+number)\s+(?:will\s+be\s+)?(?:disconnected|blocked|suspended))\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Account-blocking threat detected.",
        recommendation="Do not trust suspension or disconnection threats in unsolicited messages; verify status using your bank's official app or customer care number.",
        category="Fear & Account Threats",
    ),
    DetectionRule(
        rule_id="phish_fake_kyc_bank",
        pattern=re.compile(
            r"\b((?:verify|update|complete|renew|reactivate)\s+(?:your\s+)?(?:kyc|re-?kyc|pan(?:\s+card)?|aadhaar|bank(?:\s+details|\s+account)?)|"
            r"kyc\s+(?:verification|update|pending|expired)|"
            r"pan\s+(?:update|verification)\s+(?:required|pending))\b",
            re.IGNORECASE,
        ),
        weight=22,
        indicator="KYC verification request detected.",
        recommendation="Never complete KYC updates through links sent over SMS, WhatsApp, or email. Visit an official branch or verified banking portal directly.",
        category="Fake Bank / KYC",
    ),
    DetectionRule(
        rule_id="phish_link_cta",
        pattern=re.compile(
            r"\b((?:using|via|click|tap|open|follow|visit)\s+(?:this|the|below)\s+link|"
            r"click\s+here|tap\s+here|verify\s+(?:now|here)|update\s+(?:now|here))\b",
            re.IGNORECASE,
        ),
        weight=18,
        indicator="Suspicious link indicator detected.",
        recommendation="Do not click the link or share your OTP or banking information. Verify through your bank's official channels.",
        category="Suspicious Call-to-Action",
    ),
    DetectionRule(
        rule_id="phish_credential_harvest",
        pattern=re.compile(
            r"\b(share\s+(?:your\s+)?(?:otp|pin|cvv|password)|"
            r"enter\s+(?:your\s+)?(?:otp|pin|cvv|net\s*banking|atm\s+pin|upi\s+pin)|"
            r"\b(?:otp|cvv|atm\s+pin|upi\s+pin|mpin)\b.{0,24}\b(?:verify|confirm|required|needed|send)\b)\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Sensitive credential or OTP request detected.",
        recommendation="Never share OTPs, PINs, CVVs, or passwords with anyone—official support teams never ask for them.",
        category="Credential Harvesting",
    ),
    DetectionRule(
        rule_id="phish_urgent_payment_or_lure",
        pattern=re.compile(
            r"\b(pay\s+(?:immediately|now|to\s+avoid)|"
            r"urgent\s+(?:payment|transfer)|"
            r"pending\s+(?:bill|challan|fee|tax|customs\s+duty)|"
            r"claim\s+(?:your\s+)?(?:prize|lottery|reward|cashback|refund)|"
            r"(?:won|winner\s+of)\s+(?:a\s+)?(?:prize|lottery|reward)|"
            r"enter\s+upi\s+pin\s+to\s+receive)\b",
            re.IGNORECASE,
        ),
        weight=20,
        indicator="Urgent payment request or financial lure detected.",
        recommendation="Remember that receiving money via UPI never requires entering your UPI PIN or approving a collect request.",
        category="Payment / Reward Lure",
    ),
)

DEFAULT_SAFE_NOTE = (
    "No predefined phishing message patterns matched, though subtle or novel scams can still exist."
)


def analyze_phishing_message(text: str) -> ModuleResult:
    """Analyze SMS, WhatsApp, or email text for common phishing patterns."""
    score, indicators, recommendations = evaluate_rules(text, PHISHING_RULES)
    risk_level = classify_risk(score)

    if indicators:
        summary = (
            f"Detected {len(indicators)} phishing indicator(s) in the message text "
            f"(rule-based score: {score}/100)."
        )
    else:
        summary = DEFAULT_SAFE_NOTE

    return ModuleResult(
        module_id="phishing",
        title="Phishing Message Detector",
        score=score,
        risk_level=risk_level,
        summary=summary,
        indicators=indicators,
        recommendations=recommendations,
        safety_notes=[
            "Always confirm account alerts by typing the official website address manually or calling the number on the back of your bank card.",
            "Treat unexpected urgency, KYC deadlines, or prize claims as high-risk red flags.",
        ],
    )
