"""ScamShield-Aegis Zero-Dependency Command-Line Interface.

Auto-detects URLs vs. messages, supports safe screenshot/QR code inspection (--image),
runs passive live enrichment automatically whenever a URL is detected (use --offline
to disable), logs every scan to SHA-256 tamper-evident scan_evidence.jsonl, exports
FTC/IC3 incident reports (--export-report), and runs AI summaries automatically.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from ai_explainer import explain_with_ai, identify_likely_cause, load_dotenv_file
from evidence_log import DEFAULT_LOG_PATH, append_evidence, verify_log_integrity
from media_scanner import scan_image
from report_exporter import build_incident_report, save_incident_report
from scam_analyzer import analyze_message
from url_scanner import defang_url, looks_like_single_url, scan_url


_ASCII_PUNCT_MAP = str.maketrans({
    "\u2014": " - ",  # em-dash
    "\u2013": "-",    # en-dash
    "\u2018": "'",    # left single quote
    "\u2019": "'",    # right single quote
    "\u201c": '"',    # left double quote
    "\u201d": '"',    # right double quote
    "\u2026": "...",  # ellipsis
})


def _safe_print(text: str = "") -> None:
    enc = (sys.stdout.encoding or "utf-8").lower()
    if "utf" not in enc:
        text = text.translate(_ASCII_PUNCT_MAP)
        text = text.encode(enc, errors="replace").decode(enc, errors="replace")
    print(text)


def _format_verdict_banner(verdict_label: str, verdict: str, score: int, cause: str) -> str:
    icon = {"High Risk": "[HIGH RISK]", "Caution": "[CAUTION]", "Low Risk": "[LOW RISK]"}.get(verdict, "[RESULT]")
    return (
        f"\n{icon}  {verdict_label}  (Risk Score: {score}/100)\n"
        f"Likely Cause : {cause}\n"
        + ("=" * 56)
    )


def _url_next_steps(verdict: str, flags: List[str]) -> List[str]:
    if verdict == "High Risk":
        steps = ["Do NOT open this link, sign in, or download anything from it."]
    elif verdict == "Caution":
        steps = ["Pause before opening — type the company's official website address directly into your browser instead."]
    else:
        steps = ["This link looks low-risk, though it is still smart to confirm unexpected links with the sender."]

    if any("TLS_CERT_ERROR" in f or "TLS_EXPIRED" in f for f in flags):
        steps.append("Never enter passwords or payment info on a site with a broken or expired security certificate.")
    if any("REDIRECT_TO_SUSPICIOUS_DEST" in f or "URL_SHORTENER" in f for f in flags):
        steps.append("Check the final destination domain before trusting shortened or redirected links.")
    if verdict in ("High Risk", "Caution"):
        steps.append("If you already entered a password on this site, change it immediately and enable 2FA.")
    return steps


def _print_message_report(
    result, ai_summary: str, ai_source: str, logged_hash: str = "", log_name: str = DEFAULT_LOG_PATH.name
) -> None:
    cause = identify_likely_cause(result.technical_flags, result.verdict)
    _safe_print(_format_verdict_banner(result.verdict_label, result.verdict, result.score, cause))

    _safe_print("\nPlain-English Summary:")
    _safe_print(f"  {ai_summary}")
    if ai_source:
        _safe_print(f"  (Source: {ai_source})")

    _safe_print("\nWhy we flagged this:")
    for r in result.reasons:
        _safe_print(f"  - {r}")

    _safe_print("\nWhat to do next:")
    for step in result.next_steps:
        _safe_print(f"  [ ] {step}")

    if result.extracted_urls or result.extracted_emails or result.extracted_phones:
        _safe_print("\nFound inside message (safe/defanged):")
        for u in result.extracted_urls:
            _safe_print(f"  URL   : {defang_url(u)}")
        for e in result.extracted_emails:
            _safe_print(f"  Email : {e}")
        for p in result.extracted_phones:
            _safe_print(f"  Phone : {p}")

    live_urls = [ur for ur in result.url_results if ur.live_enrichment]
    if live_urls:
        _safe_print("\nPassive Live URL Enrichment (auto):")
        for ur in live_urls:
            _safe_print(f"  [{ur.defanged_url}]")
            for k, v in ur.live_enrichment.items():
                _safe_print(f"    * {k}: {v}")

    if result.unicode_issues or result.technical_flags:
        _safe_print("\nTechnical Details:")
        for issue in result.unicode_issues:
            _safe_print(f"  * {issue}")
        if result.technical_flags:
            _safe_print(f"  * Flags: {', '.join(result.technical_flags)}")

    if logged_hash:
        _safe_print(f"\nEvidence logged -> {log_name} (SHA-256: {logged_hash[:16]}...)")
    print()


def _print_url_report(
    result,
    next_steps: List[str],
    ai_summary: str,
    ai_source: str,
    logged_hash: str = "",
    log_name: str = DEFAULT_LOG_PATH.name,
) -> None:
    label_map = {"High Risk": "Likely Scam", "Caution": "Be Careful", "Low Risk": "Safe-looking"}
    label = label_map.get(result.verdict, result.verdict)
    cause = identify_likely_cause(result.technical_flags, result.verdict)
    _safe_print(_format_verdict_banner(label, result.verdict, result.score, cause))
    _safe_print(f"Defanged URL : {result.defanged_url}")
    if result.registrable_domain:
        _safe_print(f"Real Domain  : {result.registrable_domain}")

    _safe_print("\nPlain-English Summary:")
    _safe_print(f"  {ai_summary}")
    if ai_source:
        _safe_print(f"  (Source: {ai_source})")

    _safe_print("\nWhy we flagged this:")
    for r in result.reasons:
        _safe_print(f"  - {r}")

    _safe_print("\nWhat to do next:")
    for step in next_steps:
        _safe_print(f"  [ ] {step}")

    if result.live_enrichment:
        _safe_print("\nPassive Live Enrichment (auto):")
        for k, v in result.live_enrichment.items():
            _safe_print(f"  * {k}: {v}")

    if result.technical_flags:
        _safe_print(f"\nTechnical Flags: {', '.join(result.technical_flags)}")

    if logged_hash:
        _safe_print(f"\nEvidence logged -> {log_name} (SHA-256: {logged_hash[:16]}...)")
    print()


def _print_image_report(
    media_res, ai_summary: str, ai_source: str, logged_hash: str = "", log_name: str = DEFAULT_LOG_PATH.name
) -> None:
    res = media_res.analysis
    cause = identify_likely_cause(res.technical_flags, res.verdict)
    _safe_print(_format_verdict_banner(res.verdict_label, res.verdict, res.score, cause))
    _safe_print(f"Image File   : {Path(media_res.image_path).name} ({media_res.mime_type})")
    _safe_print(f"Image SHA256 : {media_res.image_sha256[:24]}...")
    _safe_print(f"QR Engine    : {media_res.qr_engine}")
    _safe_print(f"OCR Engine   : {media_res.ocr_source}")

    if media_res.qr_payloads_defanged:
        _safe_print("\nDecoded QR Code(s) (safe/defanged):")
        for q in media_res.qr_payloads_defanged:
            _safe_print(f"  QR    : {q}")

    if media_res.warnings:
        _safe_print("\nImage Scan Notes:")
        for w in media_res.warnings:
            _safe_print(f"  ! {w}")

    _safe_print("\nPlain-English Summary:")
    _safe_print(f"  {ai_summary}")
    if ai_source:
        _safe_print(f"  (Source: {ai_source})")

    _safe_print("\nWhy we flagged this:")
    for r in res.reasons:
        _safe_print(f"  - {r}")

    _safe_print("\nWhat to do next:")
    for step in res.next_steps:
        _safe_print(f"  [ ] {step}")

    if res.extracted_urls or res.extracted_emails or res.extracted_phones:
        _safe_print("\nFound inside image (safe/defanged):")
        for u in res.extracted_urls:
            _safe_print(f"  URL   : {defang_url(u)}")
        for e in res.extracted_emails:
            _safe_print(f"  Email : {e}")
        for p in res.extracted_phones:
            _safe_print(f"  Phone : {p}")

    live_urls = [ur for ur in res.url_results if ur.live_enrichment]
    if live_urls:
        _safe_print("\nPassive Live URL Enrichment (auto):")
        for ur in live_urls:
            _safe_print(f"  [{ur.defanged_url}]")
            for k, v in ur.live_enrichment.items():
                _safe_print(f"    * {k}: {v}")

    if res.technical_flags:
        _safe_print(f"\nTechnical Flags: {', '.join(res.technical_flags)}")

    if logged_hash:
        _safe_print(f"\nEvidence logged -> {log_name} (SHA-256: {logged_hash[:16]}...)")
    print()


def _process_image(
    image_path: str,
    *,
    enable_live: bool = True,
    ai_provider: str = "auto",
    save_log: bool = True,
    log_path: Path = DEFAULT_LOG_PATH,
    as_json: bool = False,
    export_report: str | None = None,
) -> int:
    ocr_provider = "none" if (not enable_live or ai_provider == "none") else ("gemini" if ai_provider == "gemini" else "auto")
    try:
        media_res = scan_image(image_path, enable_live=enable_live, ocr_provider=ocr_provider)
    except (FileNotFoundError, ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            _safe_print(f"[IMAGE ERROR] {exc}")
        return 2

    res = media_res.analysis
    summary, src = explain_with_ai(
        media_res.combined_input or f"Image scan: {Path(media_res.image_path).name}",
        res.verdict,
        res.score,
        res.reasons,
        res.next_steps,
        provider=ai_provider,
        flags=res.technical_flags,
    )

    logged_hash = ""
    if save_log:
        defanged_all = list(dict.fromkeys(media_res.qr_payloads_defanged + [defang_url(u) for u in res.extracted_urls]))
        raw_record = f"[IMAGE sha256:{media_res.image_sha256[:16]}] {media_res.combined_input}".strip()
        entry = append_evidence(
            raw_record, res.score, res.verdict, res.technical_flags, defanged_all, log_path
        )
        logged_hash = str(entry["entry_hash"])

    saved_report: Path | None = None
    if export_report is not None:
        report_md = build_incident_report(
            raw_input=media_res.combined_input or Path(media_res.image_path).name,
            verdict=res.verdict,
            verdict_label=res.verdict_label,
            score=res.score,
            reasons=res.reasons,
            next_steps=res.next_steps,
            technical_flags=res.technical_flags,
            ai_summary=summary,
            extracted_urls=res.extracted_urls,
            extracted_emails=res.extracted_emails,
            extracted_phones=res.extracted_phones,
            qr_payloads_defanged=media_res.qr_payloads_defanged,
            image_meta={
                "file_name": Path(media_res.image_path).name,
                "mime_type": media_res.mime_type,
                "image_sha256": media_res.image_sha256,
            },
            evidence_entry_hash=logged_hash,
            log_path=log_path if save_log else None,
        )
        saved_report = save_incident_report(report_md, export_report)

    if as_json:
        payload = media_res.to_dict()
        payload["likely_cause"] = identify_likely_cause(res.technical_flags, res.verdict)
        payload["ai_summary"] = summary
        payload["ai_source"] = src
        if logged_hash:
            payload["evidence_entry_hash"] = logged_hash
        if saved_report is not None:
            payload["report_path"] = str(saved_report)
        print(json.dumps(payload, indent=2))
    else:
        _print_image_report(media_res, summary, src, logged_hash, log_path.name)
        if saved_report is not None:
            _safe_print(f"Incident report saved -> {saved_report}\n")
    return 0


def _process_input(
    raw_input: str,
    *,
    force_url: bool = False,
    enable_live: bool = True,
    ai_provider: str = "auto",
    save_log: bool = True,
    log_path: Path = DEFAULT_LOG_PATH,
    as_json: bool = False,
    export_report: str | None = None,
) -> None:
    is_url = force_url or looks_like_single_url(raw_input)

    if is_url:
        res = scan_url(raw_input, enable_live=enable_live)
        next_steps = _url_next_steps(res.verdict, res.technical_flags)
        summary, src = explain_with_ai(
            raw_input, res.verdict, res.score, res.reasons, next_steps,
            provider=ai_provider, flags=res.technical_flags,
        )
        logged_hash = ""
        if save_log:
            entry = append_evidence(
                raw_input, res.score, res.verdict, res.technical_flags, [res.defanged_url], log_path
            )
            logged_hash = str(entry["entry_hash"])

        saved_report: Path | None = None
        if export_report is not None:
            label_map = {"High Risk": "Likely Scam", "Caution": "Be Careful", "Low Risk": "Safe-looking"}
            report_md = build_incident_report(
                raw_input=raw_input,
                verdict=res.verdict,
                verdict_label=label_map.get(res.verdict, res.verdict),
                score=res.score,
                reasons=res.reasons,
                next_steps=next_steps,
                technical_flags=res.technical_flags,
                ai_summary=summary,
                extracted_urls=[raw_input],
                evidence_entry_hash=logged_hash,
                log_path=log_path if save_log else None,
            )
            saved_report = save_incident_report(report_md, export_report)

        if as_json:
            payload = res.to_dict()
            payload["likely_cause"] = identify_likely_cause(res.technical_flags, res.verdict)
            payload["next_steps"] = next_steps
            payload["ai_summary"] = summary
            payload["ai_source"] = src
            if logged_hash:
                payload["evidence_entry_hash"] = logged_hash
            if saved_report is not None:
                payload["report_path"] = str(saved_report)
            print(json.dumps(payload, indent=2))
        else:
            _print_url_report(res, next_steps, summary, src, logged_hash, log_path.name)
            if saved_report is not None:
                _safe_print(f"Incident report saved -> {saved_report}\n")
        return

    res = analyze_message(raw_input, enable_live_urls=enable_live)
    summary, src = explain_with_ai(
        raw_input, res.verdict, res.score, res.reasons, res.next_steps,
        provider=ai_provider, flags=res.technical_flags,
    )
    logged_hash = ""
    if save_log:
        entry = append_evidence(
            raw_input,
            res.score,
            res.verdict,
            res.technical_flags,
            [defang_url(u) for u in res.extracted_urls],
            log_path,
        )
        logged_hash = str(entry["entry_hash"])

    saved_report = None
    if export_report is not None:
        report_md = build_incident_report(
            raw_input=raw_input,
            verdict=res.verdict,
            verdict_label=res.verdict_label,
            score=res.score,
            reasons=res.reasons,
            next_steps=res.next_steps,
            technical_flags=res.technical_flags,
            ai_summary=summary,
            extracted_urls=res.extracted_urls,
            extracted_emails=res.extracted_emails,
            extracted_phones=res.extracted_phones,
            evidence_entry_hash=logged_hash,
            log_path=log_path if save_log else None,
        )
        saved_report = save_incident_report(report_md, export_report)

    if as_json:
        payload = res.to_dict()
        payload["likely_cause"] = identify_likely_cause(res.technical_flags, res.verdict)
        payload["ai_summary"] = summary
        payload["ai_source"] = src
        if logged_hash:
            payload["evidence_entry_hash"] = logged_hash
        if saved_report is not None:
            payload["report_path"] = str(saved_report)
        print(json.dumps(payload, indent=2))
    else:
        _print_message_report(res, summary, src, logged_hash, log_path.name)
        if saved_report is not None:
            _safe_print(f"Incident report saved -> {saved_report}\n")


def _run_interactive(enable_live: bool, ai_provider: str, save_log: bool, log_path: Path) -> int:
    _safe_print("ScamShield-Aegis — Everyday Scam & Phishing Checker")
    _safe_print("Paste ANY suspicious text, email, recruiter message, or URL (no commands needed).")
    _safe_print("URLs are checked passively automatically. Press Enter on an empty line to scan, or 'quit' to exit.\n")
    while True:
        try:
            first = input("> ")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return 0
        if first.strip().lower() in ("quit", "exit", "q"):
            return 0
        lines = [first]
        if not looks_like_single_url(first):
            while True:
                try:
                    nxt = input()
                except (EOFError, KeyboardInterrupt):
                    break
                if nxt == "":
                    break
                lines.append(nxt)
        text = "\n".join(lines).strip()
        if not text:
            continue
        _process_input(
            text,
            enable_live=enable_live,
            ai_provider=ai_provider,
            save_log=save_log,
            log_path=log_path,
        )


def main(argv=None) -> int:
    load_dotenv_file()
    parser = argparse.ArgumentParser(
        prog="scamshield-aegis",
        description="Scam, impersonation, screenshot/QR, and phishing checker (no flags required for text/URLs).",
    )
    parser.add_argument("input", nargs="*", help="Optional message or URL to scan directly without flags.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--text", "-t", help="Analyze a pasted message, email, or recruiter text.")
    group.add_argument("--url", "-u", help="Scan a single URL.")
    group.add_argument("--image", "-i", help="Safely inspect a screenshot, photo, or QR code image without opening links.")
    group.add_argument("--file", "-f", help="Analyze text loaded from a UTF-8 file.")
    group.add_argument("--stdin", action="store_true", help="Read suspicious text or URL from stdin.")
    group.add_argument("--verify-log", nargs="?", const=str(DEFAULT_LOG_PATH), help="Verify SHA-256 evidence log integrity.")

    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable automatic live URL lookups and cloud OCR; stay 100% offline.",
    )
    parser.add_argument("--live", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--ai", choices=("auto", "gemini", "ollama", "none"), default="auto", help="AI summary provider (default: auto).")
    parser.add_argument("--no-log", action="store_true", help="Disable automatic SHA-256 evidence logging.")
    parser.add_argument("--log-path", default=str(DEFAULT_LOG_PATH), help="Custom path for evidence log (.jsonl).")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    parser.add_argument(
        "--export-report",
        nargs="?",
        const="AUTO",
        default=None,
        help="Save a plain-English FTC / IC3 incident report (.md). Optionally pass a file path.",
    )

    args = parser.parse_args(argv)
    log_path = Path(args.log_path)
    save_log = not args.no_log
    enable_live = not args.offline

    if args.verify_log is not None:
        ok, count, msg = verify_log_integrity(Path(args.verify_log))
        if args.json:
            print(json.dumps({"valid": ok, "records": count, "message": msg}, indent=2))
        else:
            prefix = "[INTACT]" if ok else "[TAMPERED/ERROR]"
            _safe_print(f"{prefix} {msg}")
        return 0 if ok else 2

    if args.image:
        return _process_image(
            args.image,
            enable_live=enable_live,
            ai_provider=args.ai,
            save_log=save_log,
            log_path=log_path,
            as_json=args.json,
            export_report=args.export_report,
        )

    if args.url:
        _process_input(
            args.url,
            force_url=True,
            enable_live=enable_live,
            ai_provider=args.ai,
            save_log=save_log,
            log_path=log_path,
            as_json=args.json,
            export_report=args.export_report,
        )
        return 0

    raw_text = None
    if args.text is not None:
        raw_text = args.text
    elif args.file:
        raw_text = Path(args.file).read_text(encoding="utf-8")
    elif args.stdin:
        raw_text = sys.stdin.read()
    elif args.input:
        raw_text = " ".join(args.input).strip()

    if raw_text is None:
        return _run_interactive(enable_live, args.ai, save_log, log_path)

    _process_input(
        raw_text,
        enable_live=enable_live,
        ai_provider=args.ai,
        save_log=save_log,
        log_path=log_path,
        as_json=args.json,
        export_report=args.export_report,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())