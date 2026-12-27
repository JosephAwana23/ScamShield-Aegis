"""ScamShield-Aegis FTC / FBI IC3 Incident Report Exporter.

Pure Python standard library only. Formats a plain-English, privacy-safe
scam report (Markdown) with PII redacted, URLs defanged, tamper-evident
SHA-256 hashes, and official filing checklists for FTC and IC3.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from ai_explainer import identify_likely_cause, redact_pii
from evidence_log import DEFAULT_LOG_PATH, verify_log_integrity
from url_scanner import defang_url


def default_report_filename() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"scamshield_report_{stamp}.md"


def build_incident_report(
    *,
    raw_input: str,
    verdict: str,
    verdict_label: str,
    score: int,
    reasons: List[str],
    next_steps: List[str],
    technical_flags: List[str],
    ai_summary: str = "",
    extracted_urls: Optional[List[str]] = None,
    extracted_emails: Optional[List[str]] = None,
    extracted_phones: Optional[List[str]] = None,
    qr_payloads_defanged: Optional[List[str]] = None,
    image_meta: Optional[Dict[str, object]] = None,
    evidence_entry_hash: str = "",
    log_path: Optional[Path] = None,
) -> str:
    """Build a structured, PII-redacted scam incident report for FTC / IC3 / banks."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cause = identify_likely_cause(technical_flags, verdict)
    redacted_text, redacted_count = redact_pii(raw_input or "")
    raw_sha256 = hashlib.sha256((raw_input or "").encode("utf-8")).hexdigest()

    safe_urls = list(dict.fromkeys(defang_url(u) for u in (extracted_urls or []) if u))
    safe_qrs = list(dict.fromkeys(q for q in (qr_payloads_defanged or []) if q))
    emails = sorted(set(extracted_emails or []))
    phones = sorted(set(extracted_phones or []))

    lines: List[str] = [
        "# ScamShield-Aegis — Scam Incident Report",
        "",
        "Prepared for personal records, bank fraud departments, the **FTC (`reportfraud.ftc.gov`)**, or **FBI IC3 (`ic3.gov`)**.",
        "",
        "## 1. Incident Summary",
        f"- **Generated (UTC):** {now_utc}",
        f"- **Risk Assessment:** {verdict_label} ({verdict} — {score}/100)",
        f"- **Likely Scam Type:** {cause}",
        f"- **Original Input SHA-256:** `{raw_sha256}`",
    ]

    if evidence_entry_hash:
        chain_note = "Recorded"
        if log_path and Path(log_path).is_file():
            ok, count, _ = verify_log_integrity(Path(log_path))
            chain_note = f"Verified Intact ({count} record(s))" if ok else "Chain Warning — Re-verify Log"
        lines.append(f"- **Evidence Log Entry Hash:** `{evidence_entry_hash}` ({chain_note})")

    if ai_summary:
        lines.extend([
            "",
            "## 2. Plain-English Explanation",
            ai_summary.strip(),
        ])

    lines.extend([
        "",
        "## 3. Suspicious Content Analyzed (Personal Info Redacted)",
        f"*(Automatically redacted {redacted_count} personal info item(s) before export.)*",
        "",
        "```text",
        redacted_text.strip()[:2500] or "(No text content)",
        "```",
    ])

    if image_meta:
        lines.extend([
            "",
            "## 4. Screenshot / Photo Evidence",
            f"- **File Name:** {image_meta.get('file_name', 'unknown')}",
            f"- **Image Type:** {image_meta.get('mime_type', 'unknown')}",
            f"- **Image SHA-256:** `{image_meta.get('image_sha256', '')}`",
        ])

    lines.extend(["", "## 5. Suspicious Links, QR Codes & Contacts (Safe / Non-Clickable)"])
    if safe_urls or safe_qrs or emails or phones:
        for u in safe_urls:
            lines.append(f"- **Website Link (defanged):** `{u}`")
        for q in safe_qrs:
            lines.append(f"- **QR Code Payload (defanged):** `{q}`")
        for e in emails:
            lines.append(f"- **Email Address Found:** `{e}`")
        for p in phones:
            lines.append(f"- **Phone Number Found:** `{p}`")
    else:
        lines.append("- None extracted from the message.")

    lines.extend(["", "## 6. Warning Signs Detected"])
    for r in (reasons or ["No specific warning signs recorded."]):
        lines.append(f"- {r}")

    if technical_flags:
        lines.extend([
            "",
            f"**Technical Indicators:** `{', '.join(technical_flags)}`",
        ])

    lines.extend(["", "## 7. Recommended Safety Steps"])
    for step in (next_steps or ["Verify independently through the company's official website or app."]):
        lines.append(f"- [ ] {step}")

    lines.extend([
        "",
        "## 8. Where & How to Report This Scam",
        "- **Federal Trade Commission (FTC):** Visit `https://reportfraud.ftc.gov` (best for texts, fake jobs, gift cards, impersonation, and consumer fraud).",
        "- **FBI Internet Crime Complaint Center (IC3):** Visit `https://www.ic3.gov` (best for wire transfers, crypto scams, account takeovers, or financial loss).",
        "- **Report Spam Texts to Your Phone Carrier:** Forward suspicious text messages to **7726 (SPAM)** on most U.S. mobile carriers.",
        "- **If You Sent Money or Shared a Password:** Contact your bank or card issuer immediately using the number on the back of your card, change passwords, and turn on 2-step verification.",
        "",
        "### Filing Checklist (Have Ready Before Submitting)",
        "- [ ] Date and approximate time you received the message or call",
        "- [ ] Sender's phone number, email address, or social media username",
        "- [ ] Uncropped screenshots of the original message (keep alongside this report)",
        "- [ ] Payment method, transaction ID, and dollar amount (only if money was sent)",
        "",
    ])

    return "\n".join(lines)


def save_incident_report(report_text: str, output_path: Optional[Path | str] = None) -> Path:
    """Write an incident report to disk and return the saved path."""
    if output_path is None or str(output_path).strip().upper() == "AUTO":
        target = DEFAULT_LOG_PATH.parent / default_report_filename()
    else:
        target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report_text, encoding="utf-8")
    return target.resolve()