# Cyber Security Awareness Platform

A locally running Python Flask web application for detecting common phishing messages, suspicious website URLs, Digital Arrest scam tactics, and malicious APK lures using transparent rule-based heuristics and regular expressions.

## Project Structure

```text
CyberSecurityPlatform/
├── app.py
├── pyproject.toml
├── requirements.txt
├── detection/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── phishing.py
│   ├── url_checker.py
│   ├── digital_arrest.py
│   └── apk_awareness.py
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── result.html
│   ├── awareness.html
│   └── about.html
├── static/
│   ├── css/
│   │   └── style.css
│   ├── js/
│   │   └── script.js
│   └── images/
│       ├── phishing.svg
│       ├── url-shield.svg
│       ├── digital-arrest.svg
│       └── apk-warning.svg
└── tests/
    └── test_platform.py
```

## Setup on a New Laptop

### Prerequisites
- **Python 3.9+** ([python.org](https://www.python.org/downloads/) — on Windows, check **"Add Python to PATH"** during installation)
- **VS Code** (with the Python extension)
- **Google Chrome**

### 1. Copy the Project
Copy the `CyberSecurityPlatform` folder to the new laptop (via USB, ZIP, or Git).
> Do **not** copy `.venv/`, `__pycache__/`, or `.pytest_cache/`—create a fresh virtual environment on the new laptop instead.

### 2. Open in VS Code & Create a Virtual Environment
1. Open VS Code, click **File > Open Folder...**, and select `CyberSecurityPlatform`.
2. Open the VS Code integrated terminal (`Ctrl + \`` or **Terminal > New Terminal**).
3. Create and activate a virtual environment:

   **Windows (PowerShell or Command Prompt):**
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   ```
   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use Command Prompt.)*

   **macOS / Linux:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the Application
```bash
python app.py
```
Open **Google Chrome** and go to `http://127.0.0.1:5000`.

> **macOS note:** If port `5000` is already used by AirPlay Receiver, run `PORT=5050 python app.py` and open `http://127.0.0.1:5050`.

## Running Tests

```bash
python -m pytest -v
```

## Scope & Limitations

- Calculates **illustrative rule-based risk scores (0–100)** from predefined patterns; it is not a verified threat assessment.
- Does **not** scan APK binaries for malware or guarantee that a low-risk message or website is safe.
