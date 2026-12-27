# ScamShield-Aegis

**Plain-English scam, phishing, screenshot, and QR code ("quishing") safety checker** built to protect everyday people, families, and job seekers—without ever opening or executing suspicious links.

ScamShield-Aegis shares one pure-Python defensive core across a **zero-dependency CLI**, a **CustomTkinter desktop GUI**, and a **Flet mobile app** (Android & iOS ready).

---

## Key Features

- **Offline-First Scam & Impersonation Engine (`scam_analyzer.py`)**
  - Detects urgent/fear lures, gift card & crypto fraud, OTP/passcode theft, fake recruiters, IRS/government impersonation, package delivery texts, unpaid toll/DMV smishing, and wrong-number crypto openers.
  - Catches Unicode filter-evasion tricks (zero-width invisible characters, Cyrillic/Greek homoglyphs, Zalgo diacritics).
  - Audits pasted raw email headers for `From` vs. `Reply-To` mismatches, display-name brand spoofing, and failed `SPF` / `DKIM` / `DMARC` authentication results.
- **Zero-Click URL & Redirect Inspector (`url_scanner.py`)**
  - Detects typosquatting, brand subdomain spoofing, punycode/IDN homographs, `@`-userinfo tricks, raw/obfuscated IP hosts, suspicious TLDs, URL shorteners, and double-extension malware downloads.
  - Runs parallel passive live enrichment with a 10-minute in-memory TTL cache: DNS resolution, HTTPS/TLS certificate verification & expiry scoring, SSRF-guarded `HEAD` redirect-chain tracing with final-hop scanning, zero-key **RDAP domain age** checks, and optional **VirusTotal**, **Google Safe Browsing**, **URLhaus**, and **AbuseIPDB** hooks.
- **Safe Screenshot & QR Code Scanner (`media_scanner.py`)**
  - Validates image magic bytes, hashes files with SHA-256, decodes QR codes locally via OpenCV (`opencv-python-headless`) or `pyzbar`, and extracts text from screenshots via optional Gemini Vision REST OCR.
  - Flags QR phishing (`QUISHING_QR_LINK`) and risky direct-action QR schemes (`bitcoin:`, `upi:`, `smsto:`, `tel:`) while defanging every decoded link immediately.
- **Privacy-First AI Summaries & Forensic Evidence (`ai_explainer.py`, `evidence_log.py`, `report_exporter.py`)**
  - Automatically redacts SSNs, payment card numbers, email addresses, phone numbers, and labeled OTP codes before calling Gemini/Ollama or writing logs.
  - Logs every scan to a SHA-256 hash-chained `scan_evidence.jsonl` file (`--verify-log` detects any tampering).
  - Exports plain-English **FTC (`reportfraud.ftc.gov`) / FBI IC3 (`ic3.gov`)** incident reports with defanged URLs, redacted evidence, SHA-256 hashes, and a filing checklist.

---

## Quick Start

### 1. Zero-Dependency CLI
Works immediately on Python 3.10+ with no `pip install` required:

```bash
# Interactive mode (paste any message or URL)
python cli.py

# Direct message or bare domain scan
python cli.py "example.com"
python cli.py "FasTrak Final Notice: Unpaid toll overdue. Pay at fastrak-pay-toll.xyz/billing"

# Scan a screenshot or QR code safely without opening links
python cli.py --image path/to/screenshot.png

# Export an FTC / IC3 incident report (.md)
python cli.py "Suspicious text here" --export-report

# Stay 100% offline (no DNS, RDAP, threat intel, or cloud AI)
python cli.py "[https://paypal.com.account-verify.xyz/login](https://paypal.com.account-verify.xyz/login)" --offline --ai none

# Verify tamper-evident SHA-256 evidence log
python cli.py --verify-log
```

### 2. Desktop GUI & Mobile App
Install optional packages for the desktop UI, offline QR decoding, and mobile app:

```bash
pip install -r requirements.txt

# Launch Desktop GUI (CustomTkinter)
python app_gui.py

# Launch Mobile App Preview (Flet 1.0)
python mobile_app.py
```

### 3. Optional API Keys (`.env`)
Copy `.env.example` to `.env` and add any keys you want to enable (all keys are optional—offline heuristics, DNS, TLS, redirects, and RDAP work without keys):

- `GEMINI_API_KEY` — Plain-English AI summaries & screenshot OCR
- `VIRUSTOTAL_API_KEY` — URL & domain/IP reputation lookups
- `GOOGLE_SAFE_BROWSING_API_KEY` — Malware & social engineering lookups
- `URLHAUS_AUTH_KEY` — Active malware URL database lookups
- `ABUSEIPDB_API_KEY` — Host IP abuse confidence scoring

---

## Packaging the Phone App

Package `mobile_app.py` into a standalone Android `.apk` (for sideloading or GitHub Releases) or `.aab` (for Google Play) using Flet:

```bash
flet build apk
```

The same codebase supports iOS packaging via `flet build ipa` on macOS.

---

## Running Tests

The unit test suite runs 100% offline with Python's standard library:

```bash
python -m unittest test_shield.py -v
```

---

## Project Layout

| File | Purpose |
| :--- | :--- |
| `url_scanner.py` | Offline URL phishing engine + parallel live enrichment (DNS, TLS, redirects, RDAP, TI feeds) |
| `scam_analyzer.py` | Message scam rules, Unicode obfuscation inspection, and raw email header auditing |
| `media_scanner.py` | Safe screenshot OCR and offline QR code ("quishing") inspection |
| `ai_explainer.py` | PII redactor, cause matcher, and pure-stdlib Gemini / Ollama REST explainer |
| `evidence_log.py` | SHA-256 hash-chained local audit log and integrity verifier |
| `report_exporter.py` | Privacy-safe Markdown FTC / FBI IC3 incident report generator |
| `cli.py` | Zero-dependency command-line interface |
| `app_gui.py` | CustomTkinter desktop interface |
| `mobile_app.py` | Plain-English Flet 1.0 mobile app |
| `test_shield.py` | Offline automated `unittest` suite |