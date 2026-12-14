"""Module 4: Malicious Application Awareness and rule-based APK threat warnings."""

from __future__ import annotations

import re

from . import DetectionRule, ModuleResult, classify_risk, evaluate_rules

APK_AWARENESS_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="apk_file_reference",
        pattern=re.compile(
            r"(\.apk\b|\b(?:download|install|open|run)\s+(?:the\s+|this\s+)?(?:attached\s+)?apk\b|"
            r"\bmod\s+apk\b|\bcracked\s+(?:app|apk)\b|\bapk\s+(?:file|link|download)\b)",
            re.IGNORECASE,
        ),
        weight=35,
        indicator="Unknown APK download link or file reference detected.",
        recommendation="Do not download or install APK files shared via SMS, WhatsApp, Telegram, or unverified websites.",
        category="Unknown APK File",
    ),
    DetectionRule(
        rule_id="apk_sideload_prompt",
        pattern=re.compile(
            r"\b(enable\s+(?:install\s+)?unknown\s+(?:sources|apps)|"
            r"allow\s+(?:from\s+)?this\s+source|"
            r"install\s+unknown\s+apps|"
            r"sideload|bypass\s+play\s+(?:store|protect)|"
            r"disable\s+play\s+protect)\b",
            re.IGNORECASE,
        ),
        weight=30,
        indicator="Instruction to bypass official app store protections detected.",
        recommendation="Never disable Google Play Protect or grant 'Install unknown apps' permission for unverified files.",
        category="Sideloading Bypass",
    ),
    DetectionRule(
        rule_id="apk_impersonated_lure",
        pattern=re.compile(
            r"\b((?:rto\s+challan|e-?challan|pm\s+kisan|wedding\s+invitation|marriage\s+card|"
            r"bank\s+kyc|customer\s+support|courier\s+tracking|electricity\s+update)\s*(?:app|apk))\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Common malicious APK lure theme detected (challan, invite, KYC, or support app).",
        recommendation="Attackers disguise spyware APKs as wedding invites, e-challans, government schemes, or bank KYC apps to steal SMS OTPs.",
        category="Fake App Lure",
    ),
    DetectionRule(
        rule_id="apk_remote_access_coercion",
        pattern=re.compile(
            r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s+shar(?:e|ing)\s+app|"
            r"remote\s+(?:access|support)\s+app)\b",
            re.IGNORECASE,
        ),
        weight=25,
        indicator="Remote-access or screen-sharing app request detected.",
        recommendation="Never install remote-access apps (such as AnyDesk or QuickSupport) at the request of an unknown caller or support agent.",
        category="Remote Access Abuse",
    ),
    DetectionRule(
        rule_id="apk_risky_permissions",
        pattern=re.compile(
            r"\b(grant\s+(?:all|sms|accessibility|contact|call\s+log)\s+permissions?|"
            r"accessibility\s+service|read_sms|receive_sms|bind_accessibility_service|"
            r"read\s+your\s+sms|forward\s+sms)\b",
            re.IGNORECASE,
        ),
        weight=20,
        indicator="High-risk mobile permission request detected (SMS / Accessibility).",
        recommendation="Deny SMS, Accessibility, and Call Log permissions for apps that do not strictly require them; malicious APKs abuse them to intercept OTPs.",
        category="Excessive Permissions",
    ),
)

APK_SAFETY_GUIDE = [
    "Only install apps from official stores (Google Play Store or Apple App Store) and check the verified publisher name.",
    "Never install .apk files received in WhatsApp groups, SMS links, wedding invitations, or e-challan messages.",
    "Review app permissions carefully—flashlights, calculators, or invitation apps should never need SMS, Contacts, or Accessibility access.",
    "This module provides rule-based awareness warnings, not static or dynamic malware scanning of APK binaries.",
]


def analyze_apk_awareness(text: str, urls: list[str] | None = None) -> ModuleResult:
    """Analyze text and URLs for malicious APK distribution patterns and unsafe app prompts."""
    combined_input = text or ""
    if urls:
        combined_input = f"{combined_input}\n" + "\n".join(urls)

    score, indicators, recommendations = evaluate_rules(combined_input, APK_AWARENESS_RULES)
    risk_level = classify_risk(score)

    if indicators:
        summary = (
            f"Detected {len(indicators)} malicious-application warning sign(s) "
            f"(rule-based score: {score}/100)."
        )
    else:
        summary = (
            "No APK download or unsafe app-permission prompts matched in the submitted input."
        )

    return ModuleResult(
        module_id="apk_awareness",
        title="Malicious Application Awareness",
        score=score,
        risk_level=risk_level,
        summary=summary,
        indicators=indicators,
        recommendations=recommendations,
        safety_notes=APK_SAFETY_GUIDE,
    )
