"""Flask web application for the Cyber Security Awareness Platform."""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request

from detection.analyzer import analyze_submission

app = Flask(__name__)

SAMPLE_SCENARIOS: list[dict[str, str]] = [
    {
        "id": "kyc-phishing",
        "label": "Fake Bank KYC SMS",
        "focus": "all",
        "message": (
            "Your bank account will be blocked today. Verify your KYC immediately "
            "using this link: http://sbi-kyc-update-now.xyz/verify"
        ),
        "url": "http://sbi-kyc-update-now.xyz/verify",
    },
    {
        "id": "digital-arrest",
        "label": "Digital Arrest Threat",
        "focus": "digital_arrest",
        "message": (
            "This is CBI Cyber Crime Branch. An FIR is registered against your Aadhaar "
            "for money laundering and an illegal parcel with drugs. You are under "
            "digital arrest. Stay on WhatsApp video call, do not tell anyone, and "
            "transfer Rs 50,000 to the RBI verification account for clearance."
        ),
        "url": "",
    },
    {
        "id": "malicious-apk",
        "label": "Fake Challan APK",
        "focus": "apk_awareness",
        "message": (
            "Pending RTO e-Challan notice. Download the attached RTO Challan APK to "
            "view fine details and enable install unknown apps if prompted: "
            "http://192.168.45.12/files/rto-echallan-update.apk"
        ),
        "url": "http://192.168.45.12/files/rto-echallan-update.apk",
    },
    {
        "id": "suspicious-url",
        "label": "Deceptive URL Only",
        "focus": "url_checker",
        "message": "",
        "url": "https://hdfc-secure-login.com@verify-kyc-portal.top/signin?session=otp",
    },
    {
        "id": "safe-example",
        "label": "Benign Message",
        "focus": "all",
        "message": "Hi, are we still meeting at the library at 4 PM to review our project slides?",
        "url": "https://www.python.org/doc/",
    },
]


@app.get("/")
def index():
    """Render the main threat analyzer workspace."""
    return render_template(
        "index.html",
        samples=SAMPLE_SCENARIOS,
        form_error=None,
        submitted_text="",
        submitted_url="",
        focus_module="all",
    )


@app.route("/analyze", methods=["GET", "POST"])
def analyze():
    """Analyze user-submitted message text and/or URL and render the report."""
    if request.method == "GET":
        return render_template(
            "index.html",
            samples=SAMPLE_SCENARIOS,
            form_error=None,
            submitted_text="",
            submitted_url="",
            focus_module="all",
        )

    message_text = (request.form.get("message_text") or "").strip()
    url_text = (request.form.get("url_text") or "").strip()
    focus_module = (request.form.get("focus_module") or "all").strip()

    if not message_text and not url_text:
        return (
            render_template(
                "index.html",
                samples=SAMPLE_SCENARIOS,
                form_error="Please paste a suspicious message, enter a website URL, or provide both before running an analysis.",
                submitted_text=message_text,
                submitted_url=url_text,
                focus_module=focus_module,
            ),
            400,
        )

    report = analyze_submission(
        message_text=message_text,
        url_text=url_text,
        focus_module=focus_module,
    )
    return render_template("result.html", report=report, focus_module=focus_module)


@app.post("/api/analyze")
def api_analyze():
    """JSON API endpoint for automated analysis and client-side integrations."""
    payload = request.get_json(silent=True) or {}
    message_text = str(payload.get("message_text") or "").strip()
    url_text = str(payload.get("url_text") or "").strip()
    focus_module = str(payload.get("focus_module") or "all").strip()

    if not message_text and not url_text:
        return (
            jsonify(
                {
                    "error": "Provide at least one of 'message_text' or 'url_text'."
                }
            ),
            400,
        )

    report = analyze_submission(
        message_text=message_text,
        url_text=url_text,
        focus_module=focus_module,
    )
    return jsonify(report.to_dict()), 200


@app.get("/awareness")
def awareness():
    """Render educational awareness guides for all four cybersecurity threat areas."""
    return render_template("awareness.html")


@app.get("/about")
def about():
    """Render project objectives, workflow, scope, and limitations."""
    return render_template("about.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False)
