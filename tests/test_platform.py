"""Comprehensive tests for detection modules and Flask routes."""

from __future__ import annotations

import pytest

from app import app
from detection.analyzer import analyze_submission
from detection.apk_awareness import analyze_apk_awareness
from detection.digital_arrest import analyze_digital_arrest
from detection.phishing import analyze_phishing_message
from detection.url_checker import analyze_urls, extract_urls


def test_prompt_kyc_phishing_example():
    text = (
        "Your bank account will be blocked today. "
        "Verify your KYC immediately using this link."
    )
    report = analyze_submission(message_text=text)
    assert report.overall_risk_level == "High Risk"
    assert report.overall_score == 85
    indicator_texts = [item["indicator"] for item in report.indicators]
    assert "Urgent language detected." in indicator_texts
    assert "Account-blocking threat detected." in indicator_texts
    assert "KYC verification request detected." in indicator_texts
    assert "Suspicious link indicator detected." in indicator_texts


def test_phishing_otp_and_payment_lure():
    result = analyze_phishing_message(
        "Pay immediately to avoid disconnection. Share your OTP to claim your refund."
    )
    assert result.score >= 60
    assert result.risk_level == "High Risk"


def test_url_detector_catches_deceptive_patterns():
    urls = [
        "http://sbi-kyc-update-now.xyz/verify",
        "http://192.168.1.50/login",
        "https://hdfcbank.com@evil-verify.top/signin",
        "https://bit.ly/3fakeLink",
        "https://xn--pypal-4ve.com/login",
    ]
    result, breakdowns = analyze_urls(urls)
    assert result.score >= 60
    assert result.risk_level == "High Risk"
    assert len(breakdowns) == len(urls)
    for item in breakdowns:
        assert item["score"] >= 25


def test_url_detector_allows_official_domain_low_risk():
    result, breakdowns = analyze_urls(["https://www.hdfcbank.com/"])
    assert result.score == 0
    assert result.risk_level == "Low Risk"
    assert breakdowns[0]["indicators"] == []


def test_extract_urls_deduplicates():
    found = extract_urls(
        "Visit http://example.xyz/login and http://example.xyz/login.",
        "http://example.xyz/login",
    )
    assert found == ["http://example.xyz/login"]


def test_digital_arrest_scam_detection():
    text = (
        "This is CBI Cyber Crime Branch. An arrest warrant is issued for money laundering. "
        "You are under digital arrest. Stay on WhatsApp video call and do not tell anyone. "
        "Transfer money to the RBI verification account."
    )
    result = analyze_digital_arrest(text)
    assert result.score >= 85
    assert result.risk_level == "High Risk"
    assert len(result.indicators) == 4


def test_apk_awareness_detection():
    text = (
        "Download the RTO challan APK from http://example.top/rto.apk "
        "and enable install unknown apps. Also install AnyDesk and grant SMS permissions."
    )
    result = analyze_apk_awareness(text, ["http://example.top/rto.apk"])
    assert result.score >= 80
    assert result.risk_level == "High Risk"
    assert len(result.indicators) >= 4


def test_benign_message_is_low_risk():
    report = analyze_submission(
        message_text="Hey, let's meet at the campus library at 3pm for study group.",
        url_text="https://www.python.org/",
    )
    assert report.overall_score == 0
    assert report.overall_risk_level == "Low Risk"


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_pages_render_successfully(client):
    for path in ("/", "/awareness", "/about"):
        resp = client.get(path)
        assert resp.status_code == 200


def test_analyze_post_requires_input(client):
    resp = client.post("/analyze", data={"message_text": "   ", "url_text": ""})
    assert resp.status_code == 400
    assert b"Please paste a suspicious message" in resp.data


def test_analyze_post_renders_result_and_escapes_html(client):
    resp = client.post(
        "/analyze",
        data={
            "message_text": "<script>alert(1)</script> Verify your KYC immediately",
            "url_text": "http://sbi-kyc.xyz/login",
            "focus_module": "all",
        },
    )
    assert resp.status_code == 200
    assert b"Threat Analysis Report" in resp.data
    assert b"<script>alert(1)</script>" not in resp.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in resp.data


def test_api_analyze_json_roundtrip(client):
    bad_resp = client.post("/api/analyze", json={})
    assert bad_resp.status_code == 400

    ok_resp = client.post(
        "/api/analyze",
        json={
            "message_text": "Your bank account will be blocked today. Verify your KYC immediately using this link."
        },
    )
    assert ok_resp.status_code == 200
    payload = ok_resp.get_json()
    assert payload["overall_score"] == 85
    assert payload["overall_risk_level"] == "High Risk"
