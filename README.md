# ScamShield-Aegis

**Everyday scam, phishing, and QR-code ("quishing") defense for iOS, Android, and desktop—built with privacy-first threat intelligence, OWASP LLM01 prompt-injection protection, and tamper-evident SHA-256 forensic logging.**

ScamShield-Aegis lets anyone inspect suspicious texts, emails, links, screenshots, and real-world QR codes **without ever opening a malicious link**.

---

## Download for Android (Zero Setup)

1. Go to the **[Latest Release (v1.3.0)](https://github.com/JosephAwana23/ScamShield-Aegis/releases/latest)** and download **`ScamShield-Aegis-v1.3.0-android.apk`**.
2. Verify the download against the **SHA-256 checksum** listed in the release notes.
3. Open the APK on your Android phone to install (allow **Install unknown apps** if prompted; if Play Protect warns about an unrecognized GitHub build, tap **More details → Install anyway**).
4. Open **ScamShield**—**Cloud Shield** is active automatically with zero API key setup required.

---

## Use on iPhone / iPad (iOS Web App — Zero Setup)

iPhone and iPad users can install **ScamShield-Aegis** directly from Safari with no App Store account, no sideloading, and no 7-day re-signing required:

1. Open **[scamshield-aegis-relay.onrender.com](https://scamshield-aegis-relay.onrender.com)** in **Safari** on your iPhone or iPad.
2. Tap the **Share** button (the square with an up arrow at the bottom of Safari).
3. Scroll down and tap **Add to Home Screen**, then tap **Add**.
4. Launch **ScamShield** from your Home Screen like a native app—paste suspicious texts or URLs, upload scam screenshots, or tap **📷 Scan QR** to inspect physical QR codes safely over HTTPS without ever opening the link.

> **For investigators & Blue Teamers:** Every scan displays a calm, plain-English verdict for everyday users first, with an expandable **🔎 Investigator / Technical Details** drawer underneath containing red flags, technical tags, defanged URLs, image SHA-256 hashes, and raw VirusTotal / AbuseIPDB / TLS / redirect telemetry.


> **First-scan note:** The free Cloud Shield relay sleeps during idle periods, so the very first scan may take ~30–50 seconds to wake up. Subsequent scans finish in seconds, and built-in offline protection works immediately even without internet access.

---


## Key Capabilities

### Zero-Setup Cloud Shield Relay (Mobile)
* **Live threat intelligence out of the box:** Checks extracted links against **VirusTotal**, **Google Safe Browsing**, **URLhaus**, **AbuseIPDB**, DNS, redirect chains, TLS certificates, and RDAP domain age.
* **Plain-English AI summaries:** Translates technical security flags into 3–4 calm, jargon-free sentences with a clear likely cause and #1 safest next step.
* **Zero secrets in the APK:** API keys live strictly in encrypted server environment variables (`relay_server.py`), protected by build-time app token authentication (`RELAY_APP_TOKEN`), per-IP sliding-window rate limits (15/hour, 40/day), strict payload caps (8 KB text / 5 MB image), and zero disk retention for uploaded images.
* **Privacy-first redaction:** SSNs, payment card numbers, email addresses, phone numbers, and labeled OTPs are redacted **on-device** before anything reaches the relay. Power users can also add personal keys privately on-device via **Settings (gear icon)** for direct mode.

### Live Camera QR & Screenshot Scanner
* **Scan physical QR codes safely:** Point your phone's rear camera at QR codes on parking meters, flyers, packages, or printed notices using **Scan QR / Notice with Camera**. Links are decoded, defanged (`hxxps://example[.]com`), and inspected without opening a browser.
* **Gallery screenshot support:** Use **Pick Saved Screenshot / Photo** to inspect saved texts, emails, or QR photos via **OpenCV** QR decoding + **Gemini Vision OCR**.
* **Minimal permissions:** Requests only Android `CAMERA` permission—no microphone access required.

### OWASP LLM01 / MITRE ATLAS AML.T0051 Prompt-Injection Blocker
* **Stage 1 circuit breaker:** Detects direct and indirect prompt-injection attempts (instruction override, prompt extraction, role hijacking, filter bypass, data exfiltration, unauthorized transfer, and verdict tampering) in both pasted text and OCR-extracted images.
* **Anti-evasion normalization:** Normalizes Unicode (`NFKC`), strips zero-width bypass characters, collapses dotted obfuscation, and decodes leetspeak (e.g., `1gn0r3`, `pr3vi0u$`) before rule matching.
* **Zero LLM exposure on attacks:** Blocked prompts short-circuit before calling Gemini or Ollama (spending zero API quota), escalate the risk score, and log `PROMPT_INJECTION_ATTEMPT` + matched rule tags to the evidence chain.
* **Hardened AI guardrails:** Untrusted text is isolated inside `<untrusted_message>` boundaries, and an output guardrail blocks unsafe advice (such as recommending a native phone camera for suspicious QR codes).

### Forensic Logging & Incident Reporting
* **Tamper-evident SHA-256 chain:** Every scan appends a hash-chained record to `scan_evidence.jsonl` so investigators can verify log integrity.
* **One-tap FTC / Bank reports:** Export structured Markdown incident reports with defanged indicators, threat-intel findings, and log hashes directly to Android **Downloads** or desktop storage.

---

## Suite Components

| File | Purpose |
| :--- | :--- |
| `mobile_app.py` | Flet 1.0+ Android/iOS mobile app with Cloud Shield, live camera QR capture, and native Downloads export |
| `app_gui.py` | Windows/Desktop CustomTkinter GUI |
| `cli.py` | Zero-dependency command-line scanner |
| `scam_analyzer.py` | Offline phishing heuristic engine, URL/email/phone extraction, and risk scoring |
| `url_scanner.py` | Defanging, redirect tracing, TLS/RDAP checks, and live VirusTotal / GSB / URLhaus / AbuseIPDB enrichment |
| `media_scanner.py` | OpenCV QR decoding + Gemini Vision OCR pipeline with SHA-256 image hashing |
| `ai_explainer.py` | On-device PII redaction, OWASP LLM01 Stage 1 blocker, safety guardrails, and Gemini/Ollama REST client |
| `pwa/` | Dark-mode mobile PWA frontend (`index.html`, `manifest.json`, app icon) for iOS Safari "Add to Home Screen", live QR scanning, screenshot uploads, and investigator telemetry |
| `relay_server.py` | FastAPI privacy relay server (`Dockerfile` + `requirements-server.txt` included for Render/Docker deploy) |
| `relay_client.py` | Pure-stdlib HTTPS relay client with automatic offline fallback |
| `evidence_log.py` | Hash-chained SHA-256 forensic logger (`scan_evidence.jsonl`) |
| `report_exporter.py` | FTC / IC3 / bank-ready Markdown incident report generator |

---

## Quick Start (Desktop & Self-Hosting)

### 1. Clone & Run Desktop CLI / GUI
```powershell
git clone https://github.com/JosephAwana23/ScamShield-Aegis.git
cd ScamShield-Aegis
python cli.py "USPS: Your package is on hold. Confirm at http://usps-redeliver-now.xyz"
```

### 2. Run the Web App (PWA) Locally
```powershell
pip install -r requirements-server.txt
python -m uvicorn relay_server:app --reload
```
Open `[http://127.0.0.1:8000](http://127.0.0.1:8000)` in your browser. *(Note: live camera QR scanning on mobile devices requires HTTPS, such as your hosted Render relay, Tailscale Funnel, or Cloudflare Tunnel.)*

### Power Users: Sideload Native iOS App (`.ipa`)
An unsigned native iOS build (`ScamShield-Aegis-v1.4.0-ios-unsigned.ipa`) is attached to the **[Latest Release](https://github.com/JosephAwana23/ScamShield-Aegis/releases/latest)** along with its `.sha256` checksum.
* **Install with:** **AltStore**, **SideStore**, or **Sideloadly** using any free Apple ID (iOS requires refreshing free-account sideloads every 7 days).
* **Status:** Verified on Apple's Xcode iOS Simulator via automated CI; hardware camera/photo testing on physical iPhones is community-tested. Everyday iPhone users should use the zero-setup Safari Web App above.