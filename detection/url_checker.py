"""Module 2: Suspicious URL Detector for deceptive domains and unusual URL patterns."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlparse

from . import MatchedIndicator, ModuleResult, classify_risk

URL_EXTRACT_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "rb.gy",
        "cutt.ly",
        "is.gd",
        "ow.ly",
        "shorturl.at",
        "tiny.cc",
        "rebrand.ly",
        "v.gd",
    }
)

HIGH_RISK_TLDS = frozenset(
    {
        "xyz",
        "top",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "click",
        "work",
        "buzz",
        "support",
        "icu",
        "loan",
        "win",
        "vip",
        "shop",
        "info",
        "online",
        "site",
    }
)

# Brand keyword -> canonical official domains allowed to contain that brand
OFFICIAL_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com", "kotakbank.com"),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.in"),
    "flipkart": ("flipkart.com",),
    "rbi": ("rbi.org.in",),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
    "epfo": ("epfindia.gov.in",),
    "incometax": ("incometax.gov.in", "incometaxindia.gov.in"),
    "cbi": ("cbi.gov.in",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
}

SUSPICIOUS_PATH_REGEX = re.compile(
    r"/(login|signin|sign-in|verify|kyc|update|secure|account|banking|otp|refund|claim|challan|reward|confirm)\b",
    re.IGNORECASE,
)

DANGEROUS_DOWNLOAD_REGEX = re.compile(
    r"\.(apk|exe|bat|scr|msi|vbs|cmd)(?:$|[?#])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class UrlCheckItem:
    """Normalized URL together with parsed components."""

    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int | None
    path_and_query: str
    has_userinfo: bool


def extract_urls(text: str, explicit_url: str = "") -> list[str]:
    """Collect deduplicated URLs from both the explicit URL input and message text."""
    candidates: list[str] = []
    if explicit_url and explicit_url.strip():
        candidates.append(explicit_url.strip())
    if text:
        for match in URL_EXTRACT_REGEX.findall(text):
            cleaned = match.rstrip(".,;:!?")
            if cleaned:
                candidates.append(cleaned)

    deduped: dict[str, None] = {}
    for candidate in candidates:
        deduped.setdefault(candidate, None)
    return list(deduped.keys())


def _normalize_and_parse(raw_url: str) -> UrlCheckItem | None:
    candidate = raw_url.strip()
    if not candidate:
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = f"http://{candidate}"

    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return None

    path_and_query = parsed.path or ""
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    try:
        port = parsed.port
    except ValueError:
        port = None

    return UrlCheckItem(
        raw_url=raw_url,
        normalized_url=candidate,
        scheme=parsed.scheme.lower(),
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        has_userinfo=("@" in (parsed.netloc or "")),
    )


def _is_ip_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _matches_official_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    return any(
        hostname == official or hostname.endswith(f".{official}")
        for official in official_domains
    )


def _inspect_single_url(item: UrlCheckItem) -> tuple[int, list[MatchedIndicator], list[str]]:
    score = 0
    indicators: list[MatchedIndicator] = []
    recommendations: dict[str, None] = {}

    def add_finding(
        rule_id: str,
        category: str,
        indicator: str,
        recommendation: str,
        weight: int,
        evidence: str,
    ) -> None:
        nonlocal score
        score += weight
        indicators.append(
            MatchedIndicator(
                rule_id=rule_id,
                category=category,
                indicator=indicator,
                recommendation=recommendation,
                weight=weight,
                evidence=evidence,
            )
        )
        recommendations.setdefault(recommendation, None)

    host = item.hostname
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    if _is_ip_host(host):
        add_finding(
            "url_ip_address",
            "Suspicious Host",
            "Raw IP address used instead of a registered domain name.",
            "Legitimate banks and government portals use verified domain names, not raw IP addresses.",
            35,
            host,
        )

    if item.has_userinfo:
        add_finding(
            "url_at_obfuscation",
            "Deceptive URL Structure",
            "URL contains '@' symbol used to disguise the real destination host.",
            "Ignore everything before '@' in a URL; browsers navigate to the domain after '@'.",
            35,
            item.raw_url[:80],
        )

    if "xn--" in host:
        add_finding(
            "url_punycode",
            "Homograph Risk",
            "Punycode ('xn--') domain detected, which can impersonate trusted names.",
            "Check internationalized domains carefully for lookalike characters.",
            30,
            host,
        )

    if host in SHORTENER_DOMAINS or any(host.endswith(f".{s}") for s in SHORTENER_DOMAINS):
        add_finding(
            "url_shortener",
            "Obfuscated Destination",
            "Shortened URL hides the final destination website.",
            "Avoid opening shortened links from unknown senders unless you expand and verify the target domain first.",
            25,
            host,
        )

    matched_impersonation = False
    compact_host = host.replace("-", "")
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if (brand in host or brand in compact_host) and not _matches_official_domain(
            host, official_domains
        ):
            matched_impersonation = True
            add_finding(
                f"url_brand_{brand}",
                "Brand Impersonation",
                f"Misleading domain references '{brand.upper()}' outside official domain(s).",
                f"Verify the exact official domain (such as {official_domains[0]}) before signing in or sharing details.",
                35,
                host,
            )
            break

    if item.scheme == "http":
        add_finding(
            "url_insecure_http",
            "Insecure Transport",
            "Link uses unencrypted HTTP instead of HTTPS.",
            "Never enter passwords, OTPs, or payment details on plain HTTP websites.",
            15,
            item.normalized_url[:60],
        )

    if tld in HIGH_RISK_TLDS:
        add_finding(
            "url_high_risk_tld",
            "Suspicious Top-Level Domain",
            f"Domain uses a high-risk or frequently abused TLD (.{tld}).",
            "Treat financial, KYC, or government links using uncommon TLDs with extreme caution.",
            20,
            host,
        )

    labels = [part for part in host.split(".") if part]
    if len(labels) >= 4 and not _is_ip_host(host):
        add_finding(
            "url_excessive_subdomains",
            "Unusual URL Pattern",
            "Excessive subdomains detected, often used to mimic trusted domains.",
            "Read the root domain directly before the first '/' (the last two labels) rather than trusting earlier subdomains.",
            15,
            host,
        )

    hyphen_count = host.count("-")
    if hyphen_count >= 2:
        add_finding(
            "url_excessive_hyphens",
            "Misleading Domain Pattern",
            "Multiple hyphens in domain name detected (common in spoofed domains).",
            "Scammers frequently register hyphenated lookalike domains such as 'bank-kyc-update.com'.",
            15,
            host,
        )

    if len(item.normalized_url) > 95 or item.normalized_url.count("%") >= 3:
        add_finding(
            "url_long_or_encoded",
            "Obfuscated URL",
            "Unusually long or heavily percent-encoded URL structure detected.",
            "Inspect long or encoded URLs carefully before opening them.",
            10,
            item.normalized_url[:80],
        )

    is_known_official = any(
        _matches_official_domain(host, domains) for domains in OFFICIAL_BRAND_DOMAINS.values()
    )
    if not is_known_official and SUSPICIOUS_PATH_REGEX.search(item.path_and_query):
        # Slightly higher signal when combined with impersonation or unusual TLD
        weight = 20 if (matched_impersonation or tld in HIGH_RISK_TLDS) else 15
        add_finding(
            "url_sensitive_path",
            "Sensitive Action Path",
            "URL path targets login, KYC, OTP, or payment verification.",
            "Access login or KYC pages only by typing the official website yourself or using an official app.",
            weight,
            item.path_and_query[:80],
        )

    if DANGEROUS_DOWNLOAD_REGEX.search(item.path_and_query):
        add_finding(
            "url_executable_download",
            "Executable / APK Download",
            "URL points directly to an installable APK or executable file.",
            "Do not download APK or executable files from links in messages—only install apps from verified official app stores.",
            35,
            item.path_and_query[:80],
        )

    if item.port is not None and item.port not in (80, 443):
        add_finding(
            "url_unusual_port",
            "Unusual Network Port",
            f"URL specifies a non-standard port (:{item.port}).",
            "Standard consumer web services rarely ask users to log in on non-standard ports.",
            15,
            f"{host}:{item.port}",
        )

    return min(100, score), indicators, list(recommendations.keys())


def analyze_urls(urls: list[str]) -> tuple[ModuleResult, list[dict[str, object]]]:
    """Analyze a list of URLs and return both an aggregated ModuleResult and per-URL breakdowns."""
    if not urls:
        return (
            ModuleResult(
                module_id="url_checker",
                title="Suspicious URL Detector",
                score=0,
                risk_level="Low Risk",
                summary="No website URLs were submitted or detected in the input.",
                indicators=[],
                recommendations=[],
                safety_notes=[
                    "Always verify the root domain spelling before clicking links in messages.",
                    "A low URL score does not guarantee a site is safe; newly registered domains may still host scams.",
                ],
            ),
            [],
        )

    per_url_results: list[dict[str, object]] = []
    all_indicators: list[MatchedIndicator] = []
    all_recommendations: dict[str, None] = {}
    highest_score = 0

    for raw in urls:
        parsed = _normalize_and_parse(raw)
        if not parsed:
            per_url_results.append(
                {
                    "url": raw,
                    "hostname": "Invalid or malformed URL",
                    "score": 25,
                    "risk_level": "Low Risk",
                    "indicators": ["Malformed URL format could not be parsed cleanly."],
                }
            )
            highest_score = max(highest_score, 25)
            all_indicators.append(
                MatchedIndicator(
                    rule_id="url_malformed",
                    category="Malformed URL",
                    indicator="Submitted URL appears malformed or incomplete.",
                    recommendation="Check the link spelling carefully and avoid opening broken or obfuscated links.",
                    weight=25,
                    evidence=raw[:80],
                )
            )
            all_recommendations.setdefault(
                "Check the link spelling carefully and avoid opening broken or obfuscated links.",
                None,
            )
            continue

        score, inds, recs = _inspect_single_url(parsed)
        highest_score = max(highest_score, score)
        all_indicators.extend(inds)
        for rec in recs:
            all_recommendations.setdefault(rec, None)

        per_url_results.append(
            {
                "url": raw,
                "hostname": parsed.hostname,
                "scheme": parsed.scheme,
                "score": score,
                "risk_level": classify_risk(score),
                "indicators": [ind.indicator for ind in inds],
            }
        )

    risk_level = classify_risk(highest_score)
    if all_indicators:
        summary = (
            f"Inspected {len(urls)} URL(s) and flagged {len(all_indicators)} suspicious "
            f"pattern(s) (highest URL score: {highest_score}/100)."
        )
    else:
        summary = (
            f"Inspected {len(urls)} URL(s); no predefined suspicious URL patterns matched. "
            "Still verify domain authenticity before entering sensitive information."
        )

    module_result = ModuleResult(
        module_id="url_checker",
        title="Suspicious URL Detector",
        score=highest_score,
        risk_level=risk_level,
        summary=summary,
        indicators=all_indicators,
        recommendations=list(all_recommendations.keys()),
        safety_notes=[
            "URL inspection checks structure and known deceptive patterns only; it does not crawl or prove a site is safe.",
            "Look closely at the domain name immediately before the first '/' to spot lookalike spelling.",
        ],
    )
    return module_result, per_url_results
