"""ScamShield-Aegis Desktop GUI (Optional customtkinter).

Clean dark/calm interface built for everyday people, families, and job seekers.
Runs automatic passive live checks on detected URLs, safe screenshot/QR scanning,
FTC/IC3 incident report exports, and PII-redacted AI summaries.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from tkinter import filedialog

from ai_explainer import explain_with_ai, identify_likely_cause, load_dotenv_file
from evidence_log import DEFAULT_LOG_PATH, append_evidence, verify_log_integrity
from media_scanner import scan_image
from report_exporter import build_incident_report, default_report_filename, save_incident_report
from scam_analyzer import analyze_message
from url_scanner import defang_url

try:
    import customtkinter as ctk
except ImportError:
    print(
        "ScamShield-Aegis GUI requires optional 'customtkinter'.\n"
        "You can either install it with:\n"
        "    pip install customtkinter\n"
        "Or run the zero-dependency CLI immediately with:\n"
        "    python cli.py\n"
    )
    sys.exit(1)


# Calm, high-contrast Sentinel Slate palette
BG_DARK = "#0F172A"
CARD_BG = "#1E293B"
ACCENT_BLUE = "#38BDF8"
TEXT_MAIN = "#F8FAFC"
TEXT_MUTED = "#94A3B8"

COLOR_LOW = "#16A34A"
COLOR_CAUTION = "#D97706"
COLOR_HIGH = "#DC2626"


class ScamShieldApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("ScamShield-Aegis — Scam, Link & QR Safety Checker")
        self.geometry("860x790")
        self.minsize(740, 630)
        self.configure(fg_color=BG_DARK)

        self._tech_visible = False
        self._last_tech_text = ""
        self._last_report_md = ""

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(20, 8))

        ctk.CTkLabel(
            header,
            text="ScamShield-Aegis",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color=TEXT_MAIN,
        ).pack(anchor="w")

        ctk.CTkLabel(
            header,
            text="Paste a suspicious text, email, link, or upload a screenshot / QR code. Links are never opened.",
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MUTED,
        ).pack(anchor="w", pady=(2, 0))

        # Input Box
        input_card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=12)
        input_card.pack(fill="x", padx=24, pady=(8, 12))

        self.input_box = ctk.CTkTextbox(
            input_card,
            height=135,
            font=ctk.CTkFont(size=13),
            fg_color="#0B1220",
            text_color=TEXT_MAIN,
            border_width=1,
            border_color="#334155",
            wrap="word",
        )
        self.input_box.pack(fill="x", padx=14, pady=(14, 10))

        controls = ctk.CTkFrame(input_card, fg_color="transparent")
        controls.pack(fill="x", padx=14, pady=(0, 14))

        self.live_var = ctk.BooleanVar(value=True)
        self.ai_var = ctk.BooleanVar(value=True)
        self.log_var = ctk.BooleanVar(value=True)

        ctk.CTkCheckBox(
            controls, text="Auto live link check (when URL detected)", variable=self.live_var, font=ctk.CTkFont(size=12)
        ).pack(side="left", padx=(0, 14))
        ctk.CTkCheckBox(
            controls, text="AI summary & image OCR", variable=self.ai_var, font=ctk.CTkFont(size=12)
        ).pack(side="left", padx=(0, 14))
        ctk.CTkCheckBox(
            controls, text="Save evidence log", variable=self.log_var, font=ctk.CTkFont(size=12)
        ).pack(side="left")

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=24, pady=(0, 12))

        self.check_btn = ctk.CTkButton(
            btn_row,
            text="Check Safety",
            height=42,
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color="#0284C7",
            hover_color="#0369A1",
            command=self._on_check_clicked,
        )
        self.check_btn.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.upload_btn = ctk.CTkButton(
            btn_row,
            text="Upload Image / QR",
            height=42,
            width=155,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#0F766E",
            hover_color="#115E59",
            command=self._on_upload_image_clicked,
        )
        self.upload_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text="Clear",
            height=42,
            width=78,
            fg_color="#334155",
            hover_color="#475569",
            command=self._on_clear,
        ).pack(side="right")

        ctk.CTkButton(
            btn_row,
            text="Verify Log",
            height=42,
            width=98,
            fg_color="#334155",
            hover_color="#475569",
            command=self._on_verify_log,
        ).pack(side="right", padx=(0, 8))

        self.export_btn = ctk.CTkButton(
            btn_row,
            text="Save Report",
            height=42,
            width=108,
            fg_color="#334155",
            hover_color="#475569",
            state="disabled",
            command=self._on_export_report,
        )
        self.export_btn.pack(side="right", padx=(0, 8))

        # Verdict Card
        self.verdict_card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=12, border_width=2, border_color="#334155")
        self.verdict_card.pack(fill="x", padx=24, pady=(0, 10))

        self.verdict_title = ctk.CTkLabel(
            self.verdict_card,
            text="Ready to scan",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=TEXT_MAIN,
        )
        self.verdict_title.pack(anchor="w", padx=16, pady=(12, 2))

        self.verdict_sub = ctk.CTkLabel(
            self.verdict_card,
            text="PII is automatically redacted before any text AI summary, report export, or evidence log is saved.",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_MUTED,
            wraplength=770,
            justify="left",
        )
        self.verdict_sub.pack(anchor="w", padx=16, pady=(0, 10))

        self.score_bar = ctk.CTkProgressBar(self.verdict_card, height=10, progress_color=ACCENT_BLUE)
        self.score_bar.set(0)
        self.score_bar.pack(fill="x", padx=16, pady=(0, 14))

        # Scrollable details area
        self.scroll = ctk.CTkScrollableFrame(self, fg_color=CARD_BG, corner_radius=12)
        self.scroll.pack(fill="both", expand=True, padx=24, pady=(0, 16))

        self.reasons_label = ctk.CTkLabel(
            self.scroll,
            text="Why we flagged this",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=ACCENT_BLUE,
        )
        self.reasons_label.pack(anchor="w", padx=12, pady=(8, 4))

        self.reasons_body = ctk.CTkLabel(
            self.scroll,
            text="• Paste a message or link, or click Upload Image / QR to inspect a screenshot safely.",
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MAIN,
            justify="left",
            wraplength=750,
        )
        self.reasons_body.pack(anchor="w", padx=16, pady=(0, 10))

        self.steps_label = ctk.CTkLabel(
            self.scroll,
            text="What to do next",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=ACCENT_BLUE,
        )
        self.steps_label.pack(anchor="w", padx=12, pady=(6, 4))

        self.steps_body = ctk.CTkLabel(
            self.scroll,
            text="• Never click links, scan unknown QR codes, or share passcodes when a message feels urgent.",
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MAIN,
            justify="left",
            wraplength=750,
        )
        self.steps_body.pack(anchor="w", padx=16, pady=(0, 12))

        self.tech_toggle = ctk.CTkButton(
            self.scroll,
            text="Show Technical Details ▾",
            height=30,
            fg_color="#334155",
            hover_color="#475569",
            command=self._toggle_tech,
        )
        self.tech_toggle.pack(anchor="w", padx=12, pady=(4, 6))

        self.tech_body = ctk.CTkTextbox(
            self.scroll,
            height=190,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#0B1220",
            text_color=TEXT_MUTED,
        )
        self.tech_body.configure(state="disabled")

    def _set_busy(self, busy: bool, status_text: str = "Checking...") -> None:
        if busy:
            self.check_btn.configure(state="disabled", text=status_text)
            self.upload_btn.configure(state="disabled")
            self.export_btn.configure(state="disabled")
        else:
            self.check_btn.configure(state="normal", text="Check Safety")
            self.upload_btn.configure(state="normal")
            self.export_btn.configure(state="normal" if self._last_report_md else "disabled")

    def _on_clear(self) -> None:
        self.input_box.delete("1.0", "end")
        self._last_report_md = ""
        self.export_btn.configure(state="disabled")
        self.verdict_title.configure(text="Ready to scan", text_color=TEXT_MAIN)
        self.verdict_sub.configure(text="Paste another message, link, or upload an image / QR code to check.")
        self.verdict_card.configure(border_color="#334155")
        self.score_bar.set(0)
        self.reasons_body.configure(text="• Waiting for input.")
        self.steps_body.configure(text="• Never share passwords, OTP codes, or gift card numbers.")
        self._set_tech_text("")

    def _on_verify_log(self) -> None:
        ok, count, msg = verify_log_integrity(DEFAULT_LOG_PATH)
        color = COLOR_LOW if ok else COLOR_HIGH
        title = "Evidence Log Intact" if ok else "Evidence Log Warning"
        self.verdict_card.configure(border_color=color)
        self.verdict_title.configure(text=f"{title} ({count} records)", text_color=color)
        self.verdict_sub.configure(text=msg)
        self.score_bar.configure(progress_color=color)
        self.score_bar.set(1.0 if ok else 0.0)
        self._set_tech_text(f"Log file: {DEFAULT_LOG_PATH}\nStatus: {msg}")

    def _on_export_report(self) -> None:
        if not self._last_report_md:
            return
        dest = filedialog.asksaveasfilename(
            title="Save Scam Report for FTC / IC3 / Bank",
            initialfile=default_report_filename(),
            defaultextension=".md",
            filetypes=[("Markdown Report", "*.md"), ("Text File", "*.txt")],
        )
        if not dest:
            return
        try:
            saved = save_incident_report(self._last_report_md, dest)
            self.verdict_sub.configure(text=f"Incident report saved to: {saved}")
        except OSError as exc:
            self.verdict_sub.configure(text=f"Could not save report: {exc}")

    def _toggle_tech(self) -> None:
        self._tech_visible = not self._tech_visible
        if self._tech_visible:
            self.tech_body.pack(fill="x", padx=12, pady=(0, 10))
            self.tech_toggle.configure(text="Hide Technical Details ▴")
        else:
            self.tech_body.pack_forget()
            self.tech_toggle.configure(text="Show Technical Details ▾")

    def _set_tech_text(self, content: str) -> None:
        self._last_tech_text = content
        self.tech_body.configure(state="normal")
        self.tech_body.delete("1.0", "end")
        self.tech_body.insert("1.0", content)
        self.tech_body.configure(state="disabled")

    def _on_check_clicked(self) -> None:
        text = self.input_box.get("1.0", "end").strip()
        if not text:
            return
        self._set_busy(True, "Checking...")
        live = self.live_var.get()
        use_ai = self.ai_var.get()
        save_log = self.log_var.get()

        def worker() -> None:
            try:
                result = analyze_message(text, enable_live_urls=live)
                provider = "auto" if use_ai else "none"
                summary, ai_src = explain_with_ai(
                    text,
                    result.verdict,
                    result.score,
                    result.reasons,
                    result.next_steps,
                    provider=provider,
                    flags=result.technical_flags,
                )
                log_note = ""
                logged_hash = ""
                if save_log:
                    entry = append_evidence(
                        text,
                        result.score,
                        result.verdict,
                        result.technical_flags,
                        [defang_url(u) for u in result.extracted_urls],
                        DEFAULT_LOG_PATH,
                    )
                    logged_hash = str(entry["entry_hash"])
                    log_note = f"Evidence logged: {DEFAULT_LOG_PATH.name} (hash {logged_hash[:12]}...)"

                report_md = build_incident_report(
                    raw_input=text,
                    verdict=result.verdict,
                    verdict_label=result.verdict_label,
                    score=result.score,
                    reasons=result.reasons,
                    next_steps=result.next_steps,
                    technical_flags=result.technical_flags,
                    ai_summary=summary,
                    extracted_urls=result.extracted_urls,
                    extracted_emails=result.extracted_emails,
                    extracted_phones=result.extracted_phones,
                    evidence_entry_hash=logged_hash,
                    log_path=DEFAULT_LOG_PATH if save_log else None,
                )
                self.after(0, lambda: self._render_result(result, summary, ai_src, log_note, report_md=report_md))
            except Exception as exc:
                err_msg = f"Scan error: {type(exc).__name__}: {exc}"
                self.after(0, lambda: self._render_error(err_msg))

        threading.Thread(target=worker, daemon=True).start()

    def _on_upload_image_clicked(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select Screenshot, Photo, or QR Code Image",
            filetypes=[
                ("Image Files", "*.png *.jpg *.jpeg *.webp *.gif *.bmp"),
                ("All Files", "*.*"),
            ],
        )
        if not chosen:
            return

        self._set_busy(True, "Scanning Image...")
        live = self.live_var.get()
        use_ai = self.ai_var.get()
        save_log = self.log_var.get()

        def worker() -> None:
            try:
                ocr_provider = "auto" if use_ai else "none"
                media_res = scan_image(chosen, enable_live=live, ocr_provider=ocr_provider)
                result = media_res.analysis
                provider = "auto" if use_ai else "none"
                summary, ai_src = explain_with_ai(
                    media_res.combined_input or f"Image scan: {Path(media_res.image_path).name}",
                    result.verdict,
                    result.score,
                    result.reasons,
                    result.next_steps,
                    provider=provider,
                    flags=result.technical_flags,
                )
                log_note = ""
                logged_hash = ""
                if save_log:
                    defanged_all = list(
                        dict.fromkeys(media_res.qr_payloads_defanged + [defang_url(u) for u in result.extracted_urls])
                    )
                    raw_record = f"[IMAGE sha256:{media_res.image_sha256[:16]}] {media_res.combined_input}".strip()
                    entry = append_evidence(
                        raw_record,
                        result.score,
                        result.verdict,
                        result.technical_flags,
                        defanged_all,
                        DEFAULT_LOG_PATH,
                    )
                    logged_hash = str(entry["entry_hash"])
                    log_note = f"Evidence logged: {DEFAULT_LOG_PATH.name} (hash {logged_hash[:12]}...)"

                extra_lines = [
                    f"Image File: {Path(media_res.image_path).name} ({media_res.mime_type})",
                    f"Image SHA-256: {media_res.image_sha256}",
                    f"QR Engine: {media_res.qr_engine}",
                    f"OCR Engine: {media_res.ocr_source}",
                ]
                for qr in media_res.qr_payloads_defanged:
                    extra_lines.append(f"QR Payload (defanged): {qr}")
                for warn in media_res.warnings:
                    extra_lines.append(f"Warning: {warn}")
                if media_res.extracted_text:
                    preview = media_res.extracted_text[:400].replace("\n", " | ")
                    extra_lines.append(f"Extracted Text: {preview}")

                report_md = build_incident_report(
                    raw_input=media_res.combined_input or Path(media_res.image_path).name,
                    verdict=result.verdict,
                    verdict_label=result.verdict_label,
                    score=result.score,
                    reasons=result.reasons,
                    next_steps=result.next_steps,
                    technical_flags=result.technical_flags,
                    ai_summary=summary,
                    extracted_urls=result.extracted_urls,
                    extracted_emails=result.extracted_emails,
                    extracted_phones=result.extracted_phones,
                    qr_payloads_defanged=media_res.qr_payloads_defanged,
                    image_meta={
                        "file_name": Path(media_res.image_path).name,
                        "mime_type": media_res.mime_type,
                        "image_sha256": media_res.image_sha256,
                    },
                    evidence_entry_hash=logged_hash,
                    log_path=DEFAULT_LOG_PATH if save_log else None,
                )

                self.after(
                    0,
                    lambda: self._render_result(result, summary, ai_src, log_note, extra_lines, report_md=report_md),
                )
            except Exception as exc:
                err_msg = f"Image scan error: {type(exc).__name__}: {exc}"
                self.after(0, lambda: self._render_error(err_msg))

        threading.Thread(target=worker, daemon=True).start()

    def _render_result(
        self,
        result,
        summary: str,
        ai_src: str,
        log_note: str,
        extra_tech_lines: list[str] | None = None,
        report_md: str = "",
    ) -> None:
        color = {
            "High Risk": COLOR_HIGH,
            "Caution": COLOR_CAUTION,
            "Low Risk": COLOR_LOW,
        }.get(result.verdict, ACCENT_BLUE)

        cause = identify_likely_cause(result.technical_flags, result.verdict)
        self.verdict_card.configure(border_color=color)
        self.verdict_title.configure(
            text=f"{result.verdict_label}  —  Risk Score {result.score}/100 ({result.verdict})",
            text_color=color,
        )
        self.verdict_sub.configure(text=f"Likely Cause: {cause}\n{summary}  [{ai_src}]")
        self.score_bar.configure(progress_color=color)
        self.score_bar.set(max(0.03, result.score / 100.0))

        self.reasons_body.configure(text="\n".join(f"• {r}" for r in result.reasons))
        self.steps_body.configure(text="\n".join(f"✓ {s}" for s in result.next_steps))

        tech_lines = list(extra_tech_lines or [])
        if result.technical_flags:
            tech_lines.append("Flags: " + ", ".join(result.technical_flags))
        if result.unicode_issues:
            tech_lines.append("Unicode: " + " | ".join(result.unicode_issues))
        for u in result.extracted_urls:
            tech_lines.append(f"URL (defanged): {defang_url(u)}")
        for e in result.extracted_emails:
            tech_lines.append(f"Email: {e}")
        for p in result.extracted_phones:
            tech_lines.append(f"Phone: {p}")
        for ur in result.url_results:
            if ur.live_enrichment:
                tech_lines.append(f"Live ({ur.defanged_url}):")
                for k, v in ur.live_enrichment.items():
                    tech_lines.append(f"  • {k}: {v}")
        if log_note:
            tech_lines.append(log_note)
        self._set_tech_text("\n".join(tech_lines) if tech_lines else "No additional technical indicators.")

        self._last_report_md = report_md
        self._set_busy(False)

    def _render_error(self, err_msg: str) -> None:
        self.verdict_card.configure(border_color=COLOR_HIGH)
        self.verdict_title.configure(text="Scan failed", text_color=COLOR_HIGH)
        self.verdict_sub.configure(text=err_msg)
        self._set_busy(False)


def main() -> None:
    load_dotenv_file()
    app = ScamShieldApp()
    app.mainloop()


if __name__ == "__main__":
    main()