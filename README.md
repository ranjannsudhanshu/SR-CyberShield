<p align="center">
  <img src="https://img.shields.io/badge/SR%20CYBERLABS-CYBER%20SECURITY-0f172a?style=for-the-badge&logo=shield&logoColor=22d3ee" alt="SR CyberLabs — Cybersecurity" />
</p>
<p align="center"><strong>Malicious URL Analysis · Risk Indicators · Security Awareness</strong></p>

[![CI](https://github.com/ranjannsudhanshu/SR-CyberShield/actions/workflows/ci.yml/badge.svg)](https://github.com/ranjannsudhanshu/SR-CyberShield/actions/workflows/ci.yml)

# 🛡️ SR CyberShield

**Malicious URL Risk Detector | SR CyberLabs**

SR CyberShield is a Python and Streamlit cybersecurity learning project that analyzes URL characteristics and highlights indicators that may be associated with suspicious links.

> **Important:** This is a preliminary awareness tool, not a guarantee that a URL is safe or malicious. Do not use its result as the only basis for a security decision.

## Preview

![SR CyberShield application screenshot](./Screenshot%202026-10-24%20011828.png)

## Features

- **URL risk analysis** — inspects URL characteristics and patterns.
- **Risk indicators** — explains signals that may deserve closer review.
- **User authentication** — provides an account-based application interface.
- **Scan history** — keeps scan records locally for later review.
- **Safer inspection workflow** — does not automatically open the submitted URL.

## Technology

- Python
- Streamlit
- SQLite
- Regular expressions and URL parsing

## Project structure

```text
SR-CyberShield/
├── app.py
├── auth.py
├── url_analyzer.py
├── requirements.txt
├── .gitignore
├── SECURITY.md
└── README.md
```

## Local Application URL\n\nAfter launching Streamlit, open **http://localhost:8501** in your browser. This address works only on the computer running the application.\n\n## Run locally

### 1. Clone

```bash
git clone https://github.com/ranjannsudhanshu/SR-CyberShield.git
cd SR-CyberShield
```

### 2. Create and activate a virtual environment

**Windows Command Prompt:**

```cmd
python -m venv .venv
.venv\Scripts\activate
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install and run

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

## Security and privacy notes

- Treat every result as an indicator, not a verdict.
- Do not enter passwords, private tokens, or other secrets into URL fields.
- Review local database and authentication configuration before deploying.
- Never commit environment files, credentials, or real user data.
- This project is for education and awareness, not a replacement for professional threat intelligence or security review.

## Quality checks

GitHub Actions runs a Python syntax check on pushes and pull requests. Dependabot is configured to check Python dependencies weekly.

## Roadmap

- Add automated unit tests for URL parsing and risk indicators.
- Expand documented test cases for benign and suspicious URL patterns.
- Improve exportable scan reports and user-facing explanations.

## Author

**Sudhanshu Ranjan** · **SR CyberLabs**

- GitHub: [@ranjannsudhanshu](https://github.com/ranjannsudhanshu)
- Repository: [SR-CyberShield](https://github.com/ranjannsudhanshu/SR-CyberShield)

---
*Built for learning, cybersecurity awareness, and portfolio development.*
