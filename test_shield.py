"""Automated pure-Python unittest suite for ScamShield-Aegis."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from media_scanner import detect_image_mime, scan_image
from report_exporter import build_incident_report, save_incident_report
from ai_explainer import explain_with_ai, identify_likely_cause, redact_pii
from evidence_log import append_evidence, verify_log_integrity
from scam_analyzer import analyze_message
from url_scanner import (
    _passive_live_enrich,
    clear_live_cache,
    defang_url,
    looks_like_single_url,
    refang_url,
    scan_url,
)


class TestURLScanner(unittest.TestCase):
    def tearDown(self) -> None:
        clear_live_cache()

    def test_legitimate_urls_low_risk(self) -> None:
        for url in (
            "https://www.paypal.com/signin",
            "https://www.usps.com/manage/informed-delivery.htm",
            "https://www.linkedin.com/jobs/",
            "https://www.microsoft.com/en-us/",
        ):
            res = scan_url(url)
            self.assertEqual(res.verdict, "Low Risk", f"Unexpected false positive for {url}: {res.reasons}")
            self.assertLess(res.score, 30)

    def test_defang_refang_round_trip(self) -> None:
        raw = "https://secure.example.com/login"
        defanged = defang_url(raw)
        self.assertIn("hxxps://", defanged)
        self.assertIn("[.]", defanged)
        self.assertEqual(refang_url(defanged), raw)

    def test_single_url_detector_rejects_version_numbers(self) -> None:
        self.assertTrue(looks_like_single_url("example.com"))
        self.assertTrue(looks_like_single_url("hxxps://example[.]com/test"))
        self.assertFalse(looks_like_single_url("1.0"))
        self.assertFalse(looks_like_single_url("v2.1"))

    def test_punycode_homograph_url(self) -> None:
        res = scan_url("https://xn--pple-43d.com/verify")
        self.assertIn("PUNYCODE_IDN_HOMOGRAPH", res.technical_flags)
        self.assertGreaterEqual(res.score, 35)

    def test_brand_subdomain_and_typosquat(self) -> None:
        sub_spoof = scan_url("https://paypal.com.account-verify.xyz/login")
        self.assertIn("BRAND_SUBDOMAIN_SPOOF:paypal", sub_spoof.technical_flags)
        self.assertGreaterEqual(sub_spoof.score, 65)

        typo = scan_url("https://micros0ft-login.top/reset")
        self.assertGreaterEqual(typo.score, 50)

    def test_at_userinfo_and_raw_ip(self) -> None:
        at_res = scan_url("https://www.google.com@198.51.100.77/login")
        self.assertIn("USERINFO_AT_TRICK", at_res.technical_flags)
        self.assertGreaterEqual(at_res.score, 50)

        ip_res = scan_url("http://192.0.2.45:8080/update")
        self.assertIn("RAW_IP_HOST", ip_res.technical_flags)
        self.assertIn("ODD_PORT:8080", ip_res.technical_flags)
        self.assertGreaterEqual(ip_res.score, 65)

    def test_double_extension_download(self) -> None:
        res = scan_url("https://docs-share.click/invoice.pdf.exe")
        self.assertIn("DOUBLE_EXTENSION_DOWNLOAD", res.technical_flags)
        self.assertGreaterEqual(res.score, 65)

    def test_url_shortener_flagged(self) -> None:
        res = scan_url("https://bit.ly/3xAbCdE")
        self.assertIn("URL_SHORTENER", res.technical_flags)
        self.assertGreaterEqual(res.score, 22)

    def test_tls_cert_error_scored_but_timeout_not_penalized(self) -> None:
        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "tls_error": "certificate verify failed: self-signed certificate",
                "tls_error_kind": "cert_verification_failed",
            },
        ):
            bad_cert = scan_url("https://example.com", enable_live=True)
            self.assertIn("TLS_CERT_ERROR", bad_cert.technical_flags)
            self.assertEqual(bad_cert.verdict, "Caution")
            self.assertGreaterEqual(bad_cert.score, 30)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "tls_error": "timed out",
                "tls_error_kind": "connection_failed",
            },
        ):
            timeout_res = scan_url("https://example.com", enable_live=True)
            self.assertNotIn("TLS_CERT_ERROR", timeout_res.technical_flags)
            self.assertEqual(timeout_res.score, 0)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "tls_error": "timed out",
                "tls_error_kind": "connection_failed",
                "redirect_chain": [
                    {
                        "url": "hxxps://expired[.]badssl[.]com",
                        "error": "<urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate has expired>",
                    }
                ],
            },
        ):
            fallback_cert = scan_url("https://expired.badssl.com", enable_live=True)
            self.assertIn("TLS_CERT_ERROR", fallback_cert.technical_flags)
            self.assertEqual(fallback_cert.verdict, "Caution")

    def test_rdap_domain_age_scoring(self) -> None:
        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "rdap_domain_age": {
                    "domain": "fresh-portal.com",
                    "registered_utc": "2026-12-20",
                    "age_days": 6,
                }
            },
        ):
            new_res = scan_url("https://fresh-portal.com", enable_live=True)
            self.assertIn("NEWLY_REGISTERED_DOMAIN", new_res.technical_flags)
            self.assertGreaterEqual(new_res.score, 30)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "rdap_domain_age": {
                    "domain": "recent-portal.com",
                    "registered_utc": "2026-10-25",
                    "age_days": 62,
                }
            },
        ):
            recent_res = scan_url("https://recent-portal.com", enable_live=True)
            self.assertIn("RECENTLY_REGISTERED_DOMAIN", recent_res.technical_flags)
            self.assertGreaterEqual(recent_res.score, 12)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "rdap_domain_age": {
                    "domain": "established-site.com",
                    "registered_utc": "2010-05-01",
                    "age_days": 6083,
                }
            },
        ):
            old_res = scan_url("https://established-site.com", enable_live=True)
            self.assertNotIn("NEWLY_REGISTERED_DOMAIN", old_res.technical_flags)
            self.assertNotIn("RECENTLY_REGISTERED_DOMAIN", old_res.technical_flags)
            self.assertEqual(old_res.score, 0)

    def test_final_hop_redirect_scan_and_private_ip_block(self) -> None:
        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "redirect_chain": [
                    {"url": "hxxps://bit[.]ly/3xAbCdE", "status": 301},
                    {"url": "hxxps://paypal[.]com[.]account-verify[.]xyz/login", "status": 200},
                ],
                "final_destination": "hxxps://paypal[.]com[.]account-verify[.]xyz/login",
                "_final_destination_raw": "https://paypal.com.account-verify.xyz/login",
            },
        ):
            res = scan_url("https://bit.ly/3xAbCdE", enable_live=True)
            self.assertIn("REDIRECT_TO_SUSPICIOUS_DEST", res.technical_flags)
            self.assertEqual(res.verdict, "High Risk")
            self.assertGreaterEqual(res.score, 65)
            self.assertNotIn("_final_destination_raw", res.live_enrichment)
            self.assertIn("final_destination_scan", res.live_enrichment)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={
                "redirect_chain": [
                    {"url": "hxxps://example[.]com/go", "status": 302},
                    {"url": "hxxp://127[.]0[.]0[.]1/admin", "blocked_reason": "private_or_local_redirect"},
                ],
            },
        ):
            ssrf_res = scan_url("https://example.com/go", enable_live=True)
            self.assertIn("PRIVATE_IP_REDIRECT", ssrf_res.technical_flags)
            self.assertGreaterEqual(ssrf_res.score, 35)

    def test_parallel_live_enrichment_merges_and_caches(self) -> None:
        clear_live_cache()
        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in ("VIRUSTOTAL_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY", "URLHAUS_AUTH_KEY", "ABUSEIPDB_API_KEY")
        }
        with patch.dict(os.environ, clean_env, clear=True), \
             patch("url_scanner._run_dns_and_abuseipdb", return_value={"dns_resolved_ips": ["93.184.216.34"]}) as m_dns, \
             patch("url_scanner._check_tls_metadata", return_value={"tls_cert": {"common_name": "example.com", "days_remaining": 90}}) as m_tls, \
             patch("url_scanner._trace_redirects", return_value={
                 "redirect_chain": [
                     {"url": "hxxps://bit[.]ly/demo", "status": 301},
                     {"url": "hxxps://paypal[.]com[.]login-check[.]xyz/verify", "status": 200},
                 ],
                 "final_destination": "hxxps://paypal[.]com[.]login-check[.]xyz/verify",
                 "_final_destination_raw": "https://paypal.com.login-check.xyz/verify",
             }) as m_redir, \
             patch("url_scanner._lookup_rdap_domain_age", return_value=({"domain": "bit.ly", "registered_utc": "2008-05-18", "age_days": 6796}, None)) as m_rdap:
            first = scan_url("https://bit.ly/demo", enable_live=True)
            second = scan_url("https://bit.ly/demo", enable_live=True)

            self.assertEqual(m_dns.call_count, 1)
            self.assertEqual(m_tls.call_count, 1)
            self.assertEqual(m_redir.call_count, 1)
            self.assertEqual(m_rdap.call_count, 1)

            self.assertNotIn("cache_hit", first.live_enrichment)
            self.assertTrue(second.live_enrichment.get("cache_hit"))
            self.assertIn("REDIRECT_TO_SUSPICIOUS_DEST", first.technical_flags)
            self.assertIn("REDIRECT_TO_SUSPICIOUS_DEST", second.technical_flags)

            clear_live_cache()
            _passive_live_enrich("https://bit.ly/demo")
            self.assertEqual(m_dns.call_count, 2)


    def test_virustotal_tiered_scoring(self) -> None:
        with patch(
            "url_scanner._passive_live_enrich",
            return_value={"virustotal": {"scope": "exact_url", "malicious": 1, "suspicious": 0, "harmless": 60}},
        ):
            single = scan_url("https://example.com", enable_live=True)
            self.assertEqual(single.verdict, "Caution")
            self.assertIn("VT_MALICIOUS", single.technical_flags)

        with patch(
            "url_scanner._passive_live_enrich",
            return_value={"virustotal": {"scope": "exact_url", "malicious": 4, "suspicious": 1, "harmless": 55}},
        ):
            multi = scan_url("https://example.com", enable_live=True)
            self.assertEqual(multi.verdict, "High Risk")
            self.assertGreaterEqual(multi.score, 65)


class TestScamAnalyzer(unittest.TestCase):
    def test_legitimate_message_low_risk(self) -> None:
        msg = "Hey Jordan, are we still meeting for coffee at 10am tomorrow near Main St? Let me know!"
        res = analyze_message(msg)
        self.assertEqual(res.verdict, "Low Risk")
        self.assertLess(res.score, 30)

    def test_bare_domain_extracted_inside_message(self) -> None:
        msg = "USPS parcel held due to incomplete address. Update at track-parcel.xyz/update"
        res = analyze_message(msg)
        self.assertEqual(res.extracted_urls, ["track-parcel.xyz/update"])
        self.assertGreaterEqual(res.score, 35)
        self.assertIn("URL_SUSPICIOUS_TLD:.xyz", res.technical_flags)

    def test_uncommon_tld_bare_domain_in_analyze_message(self) -> None:
        res = analyze_message("portal.bank")
        self.assertEqual(res.extracted_urls, ["portal.bank"])
        self.assertEqual(len(res.url_results), 1)

    def test_duplicate_url_flags_are_deduplicated(self) -> None:
        msg = "Check a-site.xyz and b-site.xyz right now"
        res = analyze_message(msg)
        self.assertEqual(res.technical_flags.count("URL_SUSPICIOUS_TLD:.xyz"), 1)

    def test_toll_and_dmv_sms_scam(self) -> None:
        msg = (
            "FasTrak Final Notice: Your unpaid toll balance of $6.95 is overdue. "
            "Pay immediately at fastrak-pay-toll.xyz/billing or your driving privileges will be suspended."
        )
        res = analyze_message(msg)
        self.assertEqual(res.verdict, "High Risk")
        self.assertIn("TOLL_DMV_SCAM", res.technical_flags)
        self.assertIn("URGENCY_FEAR", res.technical_flags)
        self.assertIn("Toll / DMV", identify_likely_cause(res.technical_flags, res.verdict))

    def test_wrong_number_crypto_scam(self) -> None:
        msg = (
            "Sorry, wrong number! Hope I didn't bother you. You seem very kind, let's be friends on WhatsApp. "
            "I make guaranteed daily profits with crypto trading signals."
        )
        res = analyze_message(msg)
        self.assertIn("WRONG_NUMBER_CRYPTO_SCAM", res.technical_flags)
        self.assertGreaterEqual(res.score, 30)
        self.assertIn(res.verdict, ("Caution", "High Risk"))

    def test_email_display_name_spoof_and_auth_fail(self) -> None:
        email = (
            'From: "PayPal Security" <alert@account-notice.xyz>\n'
            "Authentication-Results: mx.google.com;\n"
            "    spf=fail (google.com: domain does not designate sender);\n"
            "    dkim=fail header.i=@paypal.com;\n"
            "    dmarc=fail (p=REJECT)\n"
            "Subject: Urgent account verification required\n"
        )
        res = analyze_message(email)
        self.assertEqual(res.verdict, "High Risk")
        self.assertIn("EMAIL_DISPLAY_NAME_SPOOF", res.technical_flags)
        self.assertIn("EMAIL_AUTH_FAIL", res.technical_flags)
        self.assertGreaterEqual(res.score, 65)

    def test_legitimate_email_auth_pass_no_false_positive(self) -> None:
        email = (
            'From: "PayPal" <service@paypal.com>\n'
            "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            "Subject: Your monthly statement is ready\n"
        )
        res = analyze_message(email)
        self.assertEqual(res.verdict, "Low Risk")
        self.assertNotIn("EMAIL_DISPLAY_NAME_SPOOF", res.technical_flags)
        self.assertNotIn("EMAIL_AUTH_FAIL", res.technical_flags)

    def test_fake_recruiter_gift_card_scam(self) -> None:
        msg = (
            "Hi! We saw your resume on Indeed and want to hire you immediately! "
            "Earn $65 per hour working from home, no experience needed. "
            "Please message HR on Telegram to complete your interview. "
            "We will send you a check to buy office equipment and Apple gift cards. "
            "Reply to hr.hiring.dept@gmail.com or visit hxxps://indeed-onboarding[.]xyz/payroll"
        )
        res = analyze_message(msg)
        self.assertEqual(res.verdict, "High Risk")
        self.assertGreaterEqual(res.score, 65)
        self.assertIn("JOB_RECRUITER_SCAM", res.technical_flags)
        self.assertIn("PAYMENT_GIFT_CRYPTO", res.technical_flags)
        self.assertIn("FREE_WEBMAIL_IMPERSONATION", res.technical_flags)
        self.assertEqual(len(res.extracted_urls), 1)
        self.assertIn("hr.hiring.dept@gmail.com", res.extracted_emails)

    def test_irs_otp_urgency_scam(self) -> None:
        msg = (
            "URGENT FINAL NOTICE from the IRS! Your account has been suspended and legal action "
            "will begin within 24 hours. Call (800) 555-0199 immediately and read us the 6-digit "
            "verification code sent to your phone."
        )
        res = analyze_message(msg)
        self.assertEqual(res.verdict, "High Risk")
        self.assertIn("GOV_TAX_IMPERSONATION", res.technical_flags)
        self.assertIn("OTP_CREDENTIAL_HARVEST", res.technical_flags)
        self.assertIn("URGENCY_FEAR", res.technical_flags)
        self.assertEqual(len(res.extracted_phones), 1)

    def test_unicode_zero_width_and_homoglyphs(self) -> None:
        msg = "P\u0430yP\u0430l \u200b\u200baccount\u200c update required"
        res = analyze_message(msg)
        self.assertIn("UNICODE_ZERO_WIDTH", res.technical_flags)
        self.assertIn("UNICODE_MIXED_SCRIPT", res.technical_flags)
        self.assertGreaterEqual(res.score, 35)

    def test_reply_to_mismatch(self) -> None:
        email = (
            "From: Security Team <alert@wellsfargo.com>\n"
            "Reply-To: support@sketchy-mail-alerts.xyz\n"
            "Subject: Confirm your account immediately\n"
        )
        res = analyze_message(email)
        self.assertIn("REPLY_TO_MISMATCH", res.technical_flags)


class TestPrivacyAndEvidence(unittest.TestCase):
    def test_pii_redaction(self) -> None:
        sample = (
            "My SSN is 123-45-6789, card 4111 2222 3333 4444, "
            "email alice@example.com, phone (555) 234-5678, OTP code: 482910."
        )
        redacted, count = redact_pii(sample)
        self.assertGreaterEqual(count, 5)
        self.assertNotIn("123-45-6789", redacted)
        self.assertNotIn("4111 2222 3333 4444", redacted)
        self.assertNotIn("alice@example.com", redacted)
        self.assertNotIn("(555) 234-5678", redacted)
        self.assertNotIn("482910", redacted)
        self.assertIn("[REDACTED-SSN]", redacted)
        self.assertIn("[REDACTED-CARD]", redacted)
        self.assertIn("[REDACTED-EMAIL]", redacted)
        self.assertIn("[REDACTED-PHONE]", redacted)

    def test_ai_explainer_offline_fallback(self) -> None:
        text, source = explain_with_ai(
            "Fake message",
            "High Risk",
            85,
            ["Asks for gift cards."],
            ["Do not reply."],
            provider="none",
        )
        self.assertEqual(source, "offline-template")
        self.assertIn("85/100", text)

    def test_tamper_evident_evidence_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "evidence.jsonl"
            append_evidence("First test msg", 10, "Low Risk", [], [], log_path)
            append_evidence("Second scam msg", 80, "High Risk", ["PAYMENT_GIFT_CRYPTO"], ["hxxps://evil[.]xyz"], log_path)

            ok, count, _ = verify_log_integrity(log_path)
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            lines = log_path.read_text(encoding="utf-8").splitlines()
            first = json.loads(lines[0])
            first["score"] = 99
            lines[0] = json.dumps(first)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok_after, _, msg_after = verify_log_integrity(log_path)
            self.assertFalse(ok_after)
            self.assertIn("Tampering", msg_after)

    
class TestMediaScanner(unittest.TestCase):
    _MINIMAL_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

    def test_detect_image_mime_magic_bytes(self) -> None:
        self.assertEqual(detect_image_mime(self._MINIMAL_PNG), "image/png")
        self.assertEqual(detect_image_mime(b"\xff\xd8\xff\xe0" + b"\x00" * 16), "image/jpeg")
        self.assertEqual(detect_image_mime(b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 8), "image/webp")
        self.assertIsNone(detect_image_mime(b"not an image file"))

    def test_scan_image_rejects_non_image_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_img = Path(tmp) / "fake.png"
            fake_img.write_text("this is plain text disguised as png", encoding="utf-8")
            with self.assertRaises(ValueError):
                scan_image(fake_img, enable_live=False, ocr_provider="none")

    def test_scan_image_quishing_qr_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "parking_qr.png"
            img_path.write_bytes(self._MINIMAL_PNG)
            with patch(
                "media_scanner.decode_qr_codes",
                return_value=(["https://paypal.com.account-verify.xyz/login"], "opencv-offline"),
            ), patch(
                "media_scanner.extract_text_from_image",
                return_value=("", "offline (AI OCR disabled)", False),
            ):
                res = scan_image(img_path, enable_live=False, ocr_provider="none")
                self.assertEqual(len(res.image_sha256), 64)
                self.assertEqual(res.qr_payloads_defanged, ["hxxps://paypal[.]com[.]account-verify[.]xyz/login"])
                self.assertIn("QUISHING_QR_LINK", res.analysis.technical_flags)
                self.assertEqual(res.analysis.verdict, "High Risk")
                self.assertIn("Quishing", identify_likely_cause(res.analysis.technical_flags, res.analysis.verdict))

    def test_scan_image_benign_qr_code_no_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "safe_qr.png"
            img_path.write_bytes(self._MINIMAL_PNG)
            with patch(
                "media_scanner.decode_qr_codes",
                return_value=(["https://www.paypal.com/signin"], "opencv-offline"),
            ), patch(
                "media_scanner.extract_text_from_image",
                return_value=("", "offline (AI OCR disabled)", False),
            ):
                res = scan_image(img_path, enable_live=False, ocr_provider="none")
                self.assertEqual(res.analysis.verdict, "Low Risk")
                self.assertNotIn("QUISHING_QR_LINK", res.analysis.technical_flags)

    def test_scan_image_risky_qr_action_scheme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "crypto_qr.png"
            img_path.write_bytes(self._MINIMAL_PNG)
            with patch(
                "media_scanner.decode_qr_codes",
                return_value=(["bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.25"], "opencv-offline"),
            ), patch(
                "media_scanner.extract_text_from_image",
                return_value=("", "offline (AI OCR disabled)", False),
            ):
                res = scan_image(img_path, enable_live=False, ocr_provider="none")
                self.assertIn("QR_RISKY_ACTION_SCHEME", res.analysis.technical_flags)
                self.assertGreaterEqual(res.analysis.score, 30)
                self.assertIn(res.analysis.verdict, ("Caution", "High Risk"))

    def test_scan_image_ocr_toll_scam_screenshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "sms_screenshot.png"
            img_path.write_bytes(self._MINIMAL_PNG)
            with patch("media_scanner.decode_qr_codes", return_value=([], "opencv-offline")), patch(
                "media_scanner.extract_text_from_image",
                return_value=(
                    "FasTrak Final Notice: Unpaid toll balance overdue. Pay immediately at fastrak-pay-toll.xyz/billing",
                    "gemini-vision:gemini-4-neon",
                    False,
                ),
            ):
                res = scan_image(img_path, enable_live=False, ocr_provider="auto")
                self.assertEqual(res.analysis.verdict, "High Risk")
                self.assertIn("TOLL_DMV_SCAM", res.analysis.technical_flags)

            
class TestReportExporter(unittest.TestCase):
    def test_incident_report_redacts_pii_and_defangs_urls(self) -> None:
        raw = "IRS alert! Send SSN 123-45-6789 and code: 482910 at https://irs-refund-claim.xyz/verify"
        report = build_incident_report(
            raw_input=raw,
            verdict="High Risk",
            verdict_label="Likely Scam",
            score=92,
            reasons=["Impersonates a government agency."],
            next_steps=["Do not reply or click links."],
            technical_flags=["GOV_TAX_IMPERSONATION", "OTP_CREDENTIAL_HARVEST"],
            ai_summary="This is a fake IRS text scam.",
            extracted_urls=["https://irs-refund-claim.xyz/verify"],
            extracted_emails=["fake.irs@gmail.com"],
        )
        self.assertNotIn("123-45-6789", report)
        self.assertNotIn("482910", report)
        self.assertIn("[REDACTED-SSN]", report)
        self.assertIn("hxxps://irs-refund-claim[.]xyz/verify", report)
        self.assertIn("reportfraud.ftc.gov", report)
        self.assertIn("ic3.gov", report)

    def test_incident_report_includes_image_forensics_and_qr(self) -> None:
        report = build_incident_report(
            raw_input="https://paypal.com.account-verify.xyz/login",
            verdict="High Risk",
            verdict_label="Likely Scam",
            score=80,
            reasons=["Hidden QR phishing link."],
            next_steps=["Do not scan this QR code."],
            technical_flags=["QUISHING_QR_LINK"],
            qr_payloads_defanged=["hxxps://paypal[.]com[.]account-verify[.]xyz/login"],
            image_meta={"file_name": "qr.png", "mime_type": "image/png", "image_sha256": "a" * 64},
            evidence_entry_hash="b" * 64,
        )
        self.assertIn("Screenshot / Photo Evidence", report)
        self.assertIn("qr.png", report)
        self.assertIn("a" * 64, report)
        self.assertIn("b" * 64, report)

    def test_save_incident_report_writes_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "ftc_report.md"
            saved = save_incident_report("# Test Report\nSafe content", out_file)
            self.assertTrue(saved.is_file())
            self.assertIn("Safe content", saved.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

