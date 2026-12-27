"""ScamShield-Aegis Mobile App (Flet 1.0+ — Android & iOS Ready).

Designed for everyday, non-technical users with plain English labels,
traffic-light safety cards, live camera QR/notice capture, gallery
screenshot scanning, automatic privacy relay support, in-app private
API key settings, and one-tap FTC/IC3 incident report saving.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path

import flet as ft

try:
    import flet_camera as fc
except ImportError:
    fc = None  # type: ignore[assignment]

try:
    import flet_permission_handler as fph
except ImportError:
    fph = None  # type: ignore[assignment]

import url_scanner
from ai_explainer import explain_with_ai, identify_likely_cause, load_dotenv_file
from evidence_log import DEFAULT_LOG_PATH, append_evidence
from media_scanner import scan_image
from relay_client import (
    DEFAULT_RELAY_TOKEN,
    DEFAULT_RELAY_URL,
    assist_message_via_relay,
    scan_image_via_relay,
)
from report_exporter import build_incident_report, default_report_filename, save_incident_report
from scam_analyzer import analyze_message
from url_scanner import defang_url


BG_DARK = "#0F172A"
CARD_BG = "#1E293B"
INPUT_BG = "#0B1220"
TEXT_MAIN = "#F8FAFC"
TEXT_MUTED = "#94A3B8"
ACCENT_BLUE = "#38BDF8"

COLOR_LOW = "#16A34A"
COLOR_CAUTION = "#D97706"
COLOR_HIGH = "#DC2626"

PLAIN_VERDICT = {
    "High Risk": ("Likely a Scam", "Do NOT tap links, reply, or send money.", COLOR_HIGH, ft.Icons.GPP_BAD_ROUNDED),
    "Caution": ("Be Careful", "Pause and check directly with the real company first.", COLOR_CAUTION, ft.Icons.WARNING_AMBER_ROUNDED),
    "Low Risk": ("Looks Safe", "No common scam warning signs were found.", COLOR_LOW, ft.Icons.VERIFIED_USER_ROUNDED),
}

API_KEY_SPECS = [
    ("SCAMSHIELD_RELAY_URL", "Relay Server URL (optional override)"),
    ("GEMINI_API_KEY", "Gemini API Key (AI summaries & screenshot text)"),
    ("VIRUSTOTAL_API_KEY", "VirusTotal API Key (link reputation)"),
    ("GOOGLE_SAFE_BROWSING_API_KEY", "Google Safe Browsing Key"),
    ("URLHAUS_AUTH_KEY", "URLhaus Auth Key (malware links)"),
    ("ABUSEIPDB_API_KEY", "AbuseIPDB Key (server reputation)"),
]


def _get_private_keys_path() -> Path:
    """Return a private, writable key storage path outside the Git repo."""
    app_data = os.getenv("FLET_APP_STORAGE_DATA")
    if app_data:
        return Path(app_data) / "api_keys.env"
    return Path.home() / ".scamshield_aegis_keys.env"


def _load_private_keys() -> None:
    """Load saved in-app API keys into os.environ (overrides empty placeholders)."""
    keys_path = _get_private_keys_path()
    if not keys_path.is_file():
        return
    try:
        for raw_line in keys_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and v:
                os.environ[k] = v
    except OSError:
        pass


def _save_private_keys(values: dict[str, str]) -> Path:
    """Persist API keys privately on-device and apply immediately to os.environ."""
    keys_path = _get_private_keys_path()
    keys_path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# ScamShield-Aegis local API keys (stored privately on device)"]
    for env_name, _label in API_KEY_SPECS:
        val = (values.get(env_name) or "").strip()
        if val:
            os.environ[env_name] = val
            lines.append(f"{env_name}={val}")
        else:
            os.environ.pop(env_name, None)
    keys_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Clear cached URL checks so newly entered threat-intel keys take effect right away
    cache = getattr(url_scanner, "_LIVE_CACHE", None)
    if isinstance(cache, dict):
        cache.clear()
    return keys_path


def _get_relay_url() -> str:
    custom = os.getenv("SCAMSHIELD_RELAY_URL", "").strip()
    return custom or DEFAULT_RELAY_URL.strip()


def _count_personal_api_keys() -> int:
    count = 0
    for env_name, _ in API_KEY_SPECS:
        if env_name == "SCAMSHIELD_RELAY_URL":
            continue
        val = os.getenv(env_name, "").strip()
        if val and not val.lower().startswith("your_"):
            count += 1
    return count


async def main(page: ft.Page) -> None:
    load_dotenv_file()
    _load_private_keys()

    page.title = "ScamShield"
    page.theme_mode = ft.ThemeMode.DARK
    page.bgcolor = BG_DARK
    page.padding = 0

    # Keep a phone-sized window when previewing on Windows desktop
    page.window.width = 430
    page.window.height = 840

    # Flet 1.0 services
    file_picker = ft.FilePicker()
    page.services.append(file_picker)

    perm_handler = fph.PermissionHandler() if fph is not None else None
    if perm_handler is not None:
        page.services.append(perm_handler)

    state = {"last_report_md": ""}

    def _keys_badge_text() -> str:
        n = _count_personal_api_keys()
        if n > 0:
            return f"Direct mode: {n} personal API key(s) active"
        if _get_relay_url():
            return "Cloud shield active (no setup needed)"
        return "Built-in protection active (tap gear for optional keys)"

    keys_badge = ft.Text(_keys_badge_text(), size=12, color=ACCENT_BLUE)

    # Input controls
    input_field = ft.TextField(
        label="Paste a suspicious text, email, or link",
        hint_text="Example: 'USPS parcel held...' or malicious.com",
        multiline=True,
        min_lines=4,
        max_lines=7,
        bgcolor=INPUT_BG,
        color=TEXT_MAIN,
        border={
            ft.ControlState.DEFAULT: ft.OutlineInputBorder(
                border_radius=12,
                side=ft.BorderSide(color="#334155"),
            ),
            ft.ControlState.FOCUSED: ft.OutlineInputBorder(
                border_radius=12,
                side=ft.BorderSide(width=2, color=ACCENT_BLUE),
            ),
        },
    )

    live_switch = ft.Switch(
        label="Check website safety online",
        value=True,
        active_color=ACCENT_BLUE,
    )
    ai_switch = ft.Switch(
        label="Simple plain-English summary",
        value=True,
        active_color=ACCENT_BLUE,
    )

    loading_text = ft.Text("Checking for scam warning signs...", color=TEXT_MUTED, size=14)
    loading_row = ft.Row(
        controls=[
            ft.ProgressRing(width=20, height=20, stroke_width=3, color=ACCENT_BLUE),
            loading_text,
        ],
        visible=False,
        alignment=ft.MainAxisAlignment.CENTER,
    )

    # Result UI elements
    verdict_icon = ft.Icon(ft.Icons.SHIELD_OUTLINED, color=ACCENT_BLUE, size=34)
    verdict_heading = ft.Text("Ready to Check", size=22, weight=ft.FontWeight.BOLD, color=TEXT_MAIN)
    verdict_tagline = ft.Text(
        "Paste a message, point your camera at a QR code, or pick a screenshot. Links are never opened.",
        size=13,
        color=TEXT_MUTED,
    )
    score_bar = ft.ProgressBar(value=0, color=ACCENT_BLUE, bgcolor="#334155", height=8)
    cause_badge = ft.Text("", size=14, weight=ft.FontWeight.W_600, color=ACCENT_BLUE)
    summary_text = ft.Text("", size=14, color=TEXT_MAIN)

    reasons_col = ft.Column(spacing=6)
    steps_col = ft.Column(spacing=6)
    tech_text = ft.Text(
        "No technical details yet.",
        size=12,
        color=TEXT_MUTED,
        selectable=True,
    )

    verdict_card = ft.Container(
        bgcolor=CARD_BG,
        border=ft.Border.all(2, "#334155"),
        border_radius=14,
        padding=16,
        content=ft.Column(
            spacing=10,
            controls=[
                ft.Row(
                    spacing=12,
                    controls=[
                        verdict_icon,
                        ft.Column(spacing=2, expand=True, controls=[verdict_heading, verdict_tagline]),
                    ],
                ),
                score_bar,
                cause_badge,
                summary_text,
            ],
        ),
    )

    details_card = ft.Container(
        bgcolor=CARD_BG,
        border_radius=14,
        padding=16,
        visible=False,
        content=ft.Column(
            spacing=12,
            controls=[
                ft.Text("Why We Warned You", size=15, weight=ft.FontWeight.BOLD, color=ACCENT_BLUE),
                reasons_col,
                ft.Divider(color="#334155"),
                ft.Text("What To Do Next", size=15, weight=ft.FontWeight.BOLD, color=ACCENT_BLUE),
                steps_col,
                ft.Divider(color="#334155"),
                ft.ExpansionTile(
                    title=ft.Text("More Details (Optional — For Investigators)", size=13, color=TEXT_MUTED),
                    collapsed_text_color=TEXT_MUTED,
                    text_color=TEXT_MAIN,
                    controls=[ft.Container(padding=8, content=tech_text)],
                ),
            ],
        ),
    )

    save_report_btn = ft.Button(
        content="Save Report for FTC / Bank",
        icon=ft.Icons.DESCRIPTION_OUTLINED,
        bgcolor="#334155",
        color=TEXT_MAIN,
        height=46,
        disabled=True,
    )
    status_note = ft.Text("", size=12, color=TEXT_MUTED, expand=True)

    def _set_busy(busy: bool, msg: str = "Checking for scam warning signs...") -> None:
        loading_text.value = msg
        loading_row.visible = busy
        check_btn.disabled = busy
        camera_btn.disabled = busy
        photo_btn.disabled = busy
        page.update()

    def _open_settings(_e: ft.ControlEvent) -> None:
        key_fields: dict[str, ft.TextField] = {}
        for env_name, label in API_KEY_SPECS:
            current = os.getenv(env_name, "").strip()
            if current.lower().startswith("your_"):
                current = ""
            is_secret = env_name != "SCAMSHIELD_RELAY_URL"
            key_fields[env_name] = ft.TextField(
                label=label,
                value=current,
                password=is_secret,
                can_reveal_password=is_secret,
                bgcolor=INPUT_BG,
                color=TEXT_MAIN,
                text_size=13,
            )

        def _save_and_close(_ev: ft.ControlEvent) -> None:
            _save_private_keys({k: (tf.value or "") for k, tf in key_fields.items()})
            keys_badge.value = _keys_badge_text()
            n_keys = _count_personal_api_keys()
            if n_keys > 0:
                status_note.value = f"Saved privately ({n_keys} personal API key(s) active)."
            elif _get_relay_url():
                status_note.value = "Saved — using Cloud shield relay."
            else:
                status_note.value = "Saved — using built-in protection."
            page.pop_dialog()
            page.update()

        def _cancel(_ev: ft.ControlEvent) -> None:
            page.pop_dialog()
            page.update()

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Optional API Keys", size=18, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=360,
                content=ft.Column(
                    tight=True,
                    scroll=ft.ScrollMode.AUTO,
                    spacing=10,
                    controls=[
                        ft.Text(
                            "Keys are stored privately on this device only and are never shared.",
                            size=12,
                            color=TEXT_MUTED,
                        ),
                        *key_fields.values(),
                    ],
                ),
            ),
            actions=[
                ft.TextButton(content="Cancel", on_click=_cancel),
                ft.Button(
                    content="Save Keys",
                    bgcolor="#0284C7",
                    color=TEXT_MAIN,
                    on_click=_save_and_close,
                ),
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        page.show_dialog(dlg)
        page.update()

    def _render_scan(
        *,
        raw_input: str,
        res,
        summary: str,
        ai_src: str,
        logged_hash: str,
        extra_tech: list[str] | None = None,
        qr_payloads: list[str] | None = None,
        image_meta: dict[str, object] | None = None,
    ) -> None:
        title, tagline, color, icon_name = PLAIN_VERDICT.get(
            res.verdict, ("Check Complete", "", ACCENT_BLUE, ft.Icons.INFO_OUTLINE)
        )
        cause = identify_likely_cause(res.technical_flags, res.verdict)

        verdict_icon.icon = icon_name
        verdict_icon.color = color
        verdict_heading.value = f"{title} ({res.score}/100)"
        verdict_heading.color = color
        verdict_tagline.value = tagline
        verdict_card.border = ft.Border.all(2, color)
        score_bar.value = max(0.04, res.score / 100.0)
        score_bar.color = color

        cause_badge.value = f"What this looks like: {cause}"
        summary_text.value = summary

        reasons_col.controls = [
            ft.Text(f"• {r}", size=13, color=TEXT_MAIN) for r in res.reasons
        ]
        steps_col.controls = [
            ft.Text(f"✓ {s}", size=13, color=TEXT_MAIN) for s in res.next_steps
        ]

        tech_lines = list(extra_tech or [])
        tech_lines.append(f"Summary Source: {ai_src}")
        if res.technical_flags:
            tech_lines.append("Flags: " + ", ".join(res.technical_flags))
        for u in res.extracted_urls:
            tech_lines.append(f"Safe Link: {defang_url(u)}")
        for ur in res.url_results:
            if ur.live_enrichment:
                tech_lines.append(f"Online Check ({ur.defanged_url}):")
                for k, v in ur.live_enrichment.items():
                    tech_lines.append(f"  - {k}: {v}")
        if logged_hash:
            tech_lines.append(f"Evidence Log Hash: {logged_hash}")
        tech_text.value = "\n".join(tech_lines)

        state["last_report_md"] = build_incident_report(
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
            qr_payloads_defanged=qr_payloads,
            image_meta=image_meta,
            evidence_entry_hash=logged_hash,
            log_path=DEFAULT_LOG_PATH,
        )
        save_report_btn.disabled = False
        details_card.visible = True
        status_note.value = "Saved securely to your tamper-evident evidence log."
        page.update()

    async def _run_image_scan(image_path: Path, display_name: str, *, delete_after: bool = False) -> None:
        _set_busy(True, "Reading QR code and text safely...")
        live = bool(live_switch.value)
        provider = "auto" if ai_switch.value else "none"

        def _work():
            relay_url = _get_relay_url()
            use_relay = bool(relay_url) and _count_personal_api_keys() == 0 and (live or ai_switch.value)
            relay_err = ""
            if use_relay:
                try:
                    res, rdata, summary, ai_src = scan_image_via_relay(
                        relay_url,
                        image_path,
                        enable_live=live,
                        use_ai=bool(ai_switch.value),
                        app_token=DEFAULT_RELAY_TOKEN,
                    )
                    qr_list = list(rdata.get("qr_payloads_defanged", []))
                    img_sha = str(rdata.get("image_sha256", ""))
                    combined = str(rdata.get("combined_input_redacted", "")) or display_name
                    defanged_all = list(dict.fromkeys(qr_list + list(res.extracted_urls)))
                    raw_record = f"[IMAGE sha256:{img_sha[:16]}] {combined}".strip()
                    entry = append_evidence(
                        raw_record, res.score, res.verdict, res.technical_flags, defanged_all, DEFAULT_LOG_PATH
                    )
                    extra = [
                        f"Image: {display_name} ({rdata.get('mime_type', 'image')})",
                        f"Image SHA-256: {img_sha}",
                        f"QR Engine: {rdata.get('qr_engine', 'relay')}",
                        f"OCR Engine: {rdata.get('ocr_source', 'relay')}",
                    ]
                    for q in qr_list:
                        extra.append(f"Decoded QR (safe): {q}")
                    for w in rdata.get("warnings", []):
                        extra.append(f"Note: {w}")
                    img_meta = {
                        "file_name": display_name,
                        "mime_type": rdata.get("mime_type", ""),
                        "image_sha256": img_sha,
                    }
                    return combined, res, summary, ai_src, str(entry["entry_hash"]), extra, qr_list, img_meta
                except Exception as exc:
                    relay_err = str(exc)

            media_res = scan_image(image_path, enable_live=live, ocr_provider=provider)
            res = media_res.analysis
            summary, ai_src = explain_with_ai(
                media_res.combined_input or display_name,
                res.verdict, res.score, res.reasons, res.next_steps,
                provider=provider, flags=res.technical_flags,
            )
            defanged_all = list(
                dict.fromkeys(media_res.qr_payloads_defanged + [defang_url(u) for u in res.extracted_urls])
            )
            raw_record = f"[IMAGE sha256:{media_res.image_sha256[:16]}] {media_res.combined_input}".strip()
            entry = append_evidence(
                raw_record, res.score, res.verdict, res.technical_flags, defanged_all, DEFAULT_LOG_PATH
            )
            extra = [
                f"Image: {display_name} ({media_res.mime_type})",
                f"Image SHA-256: {media_res.image_sha256}",
                f"QR Engine: {media_res.qr_engine}",
                f"OCR Engine: {media_res.ocr_source}",
            ]
            if relay_err:
                extra.append(f"Relay Fallback: {relay_err}")
            for q in media_res.qr_payloads_defanged:
                extra.append(f"Decoded QR (safe): {q}")
            img_meta = {
                "file_name": display_name,
                "mime_type": media_res.mime_type,
                "image_sha256": media_res.image_sha256,
            }
            return (
                (media_res.combined_input or display_name),
                res,
                summary,
                ai_src,
                str(entry["entry_hash"]),
                extra,
                media_res.qr_payloads_defanged,
                img_meta,
            )

        try:
            combined, res, summary, ai_src, entry_hash, extra, qr_list, img_meta = await asyncio.to_thread(_work)
            _render_scan(
                raw_input=combined,
                res=res,
                summary=summary,
                ai_src=ai_src,
                logged_hash=entry_hash,
                extra_tech=extra,
                qr_payloads=qr_list,
                image_meta=img_meta,
            )
        except Exception as exc:
            status_note.value = f"Could not scan image: {exc}"
        finally:
            if delete_after:
                try:
                    image_path.unlink(missing_ok=True)
                except OSError:
                    pass
            _set_busy(False)

    async def on_check_text(_e: ft.ControlEvent) -> None:
        text = (input_field.value or "").strip()
        if not text:
            status_note.value = "Paste a message or website link first."
            page.update()
            return

        _set_busy(True, "Checking message and links safely...")
        live = bool(live_switch.value)
        provider = "auto" if ai_switch.value else "none"

        def _work():
            relay_url = _get_relay_url()
            use_relay = bool(relay_url) and _count_personal_api_keys() == 0 and (live or ai_switch.value)
            if use_relay:
                local_res = analyze_message(text, enable_live_urls=False)
                try:
                    res, summary, ai_src = assist_message_via_relay(
                        relay_url,
                        raw_text=text,
                        local_res=local_res,
                        enable_live=live,
                        use_ai=bool(ai_switch.value),
                        app_token=DEFAULT_RELAY_TOKEN,
                    )
                except Exception as relay_exc:
                    res = analyze_message(text, enable_live_urls=live)
                    summary, ai_src = explain_with_ai(
                        text, res.verdict, res.score, res.reasons, res.next_steps,
                        provider="none", flags=res.technical_flags,
                    )
                    ai_src = f"{ai_src} (relay fallback: {relay_exc})"
            else:
                res = analyze_message(text, enable_live_urls=live)
                summary, ai_src = explain_with_ai(
                    text, res.verdict, res.score, res.reasons, res.next_steps,
                    provider=provider, flags=res.technical_flags,
                )
            entry = append_evidence(
                text, res.score, res.verdict, res.technical_flags,
                [defang_url(u) for u in res.extracted_urls], DEFAULT_LOG_PATH,
            )
            return res, summary, ai_src, str(entry["entry_hash"])

        try:
            res, summary, ai_src, entry_hash = await asyncio.to_thread(_work)
            _render_scan(raw_input=text, res=res, summary=summary, ai_src=ai_src, logged_hash=entry_hash)
        except Exception as exc:
            status_note.value = f"Could not finish scan: {exc}"
        finally:
            _set_busy(False)

    async def on_open_camera(_e: ft.ControlEvent) -> None:
        if fc is None or page.platform not in (ft.PagePlatform.ANDROID, ft.PagePlatform.IOS):
            status_note.value = "Live camera works on Android & iOS phones. Use 'Pick Screenshot / Photo' on desktop."
            page.update()
            return

        if perm_handler is not None:
            try:
                perm_status = await perm_handler.request(fph.Permission.CAMERA)
                granted = perm_status is not None and perm_status.name.upper() in ("GRANTED", "LIMITED")
                if not granted:
                    status_note.value = "Camera permission denied. Allow Camera in phone Settings to scan QR codes."
                    page.update()
                    return
            except Exception as exc:
                status_note.value = f"Camera permission check failed: {exc}"
                page.update()
                return

        cam_state = {"ready": False, "capturing": False}
        cam_status = ft.Text("Starting rear camera...", size=12, color=TEXT_MUTED)
        cam_preview = fc.Camera(
            expand=True,
            preview_enabled=True,
            content=ft.Container(
                alignment=ft.Alignment.CENTER,
                content=ft.Icon(
                    ft.Icons.CENTER_FOCUS_STRONG,
                    color=ft.Colors.WHITE_70,
                    size=64,
                ),
            ),
        )

        async def _close_camera(_ev=None) -> None:
            if cam_state["ready"]:
                try:
                    await cam_preview.pause_preview()
                except Exception:
                    pass
                cam_state["ready"] = False
            page.pop_dialog()
            page.update()

        async def _capture_and_scan(_ev: ft.ControlEvent) -> None:
            if not cam_state["ready"] or cam_state["capturing"]:
                return
            cam_state["capturing"] = True
            capture_btn.disabled = True
            cam_status.value = "Capturing photo safely..."
            page.update()

            try:
                photo_bytes = await cam_preview.take_picture()
            except Exception as exc:
                cam_status.value = f"Could not capture photo: {exc}"
                cam_state["capturing"] = False
                capture_btn.disabled = False
                page.update()
                return

            await _close_camera()

            if not photo_bytes:
                status_note.value = "No image captured. Please try again."
                page.update()
                return

            tmp_dir = Path(os.getenv("FLET_APP_STORAGE_TEMP") or tempfile.gettempdir())
            tmp_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = tmp_dir / "scamshield_camera_capture.jpg"
            tmp_path.write_bytes(photo_bytes)
            await _run_image_scan(tmp_path, "camera_qr_scan.jpg", delete_after=True)

        capture_btn = ft.Button(
            content="Capture & Scan",
            icon=ft.Icons.QR_CODE_SCANNER,
            bgcolor="#0F766E",
            color=TEXT_MAIN,
            disabled=True,
            on_click=_capture_and_scan,
        )

        cam_dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Scan QR Code or Notice", size=18, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=340,
                height=390,
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.Container(
                            expand=True,
                            bgcolor="#000000",
                            border_radius=12,
                            clip_behavior=ft.ClipBehavior.HARD_EDGE,
                            content=cam_preview,
                        ),
                        cam_status,
                    ],
                ),
            ),
            actions=[
                ft.TextButton(content="Cancel", on_click=_close_camera),
                capture_btn,
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )

        page.show_dialog(cam_dlg)
        page.update()

        try:
            await asyncio.sleep(0.15)
            cameras = await cam_preview.get_available_cameras()
            if not cameras:
                cam_status.value = "No camera found on this device."
                page.update()
                return

            back_cam = next(
                (c for c in cameras if c.lens_direction == fc.CameraLensDirection.BACK),
                cameras[0],
            )
            await cam_preview.initialize(
                description=back_cam,
                resolution_preset=fc.ResolutionPreset.HIGH,
                enable_audio=False,
                image_format_group=fc.ImageFormatGroup.JPEG,
            )
            cam_state["ready"] = True
            capture_btn.disabled = False
            cam_status.value = "Center the QR code or text, then tap Capture & Scan."
            page.update()
        except Exception as exc:
            cam_status.value = f"Camera error: {exc}"
            page.update()

    async def on_scan_photo(_e: ft.ControlEvent) -> None:
        files = await file_picker.pick_files(
            dialog_title="Choose a Screenshot or QR Photo",
            allow_multiple=False,
            allowed_extensions=["png", "jpg", "jpeg", "webp", "gif", "bmp"],
        )
        if not files or not files[0].path:
            return
        chosen = Path(files[0].path)
        await _run_image_scan(chosen, chosen.name, delete_after=False)

    async def on_save_report(_e: ft.ControlEvent) -> None:
        if not state["last_report_md"]:
            return
        report_name = default_report_filename()
        report_bytes = state["last_report_md"].encode("utf-8")
        try:
            dest = await file_picker.save_file(
                dialog_title="Save Scam Report",
                file_name=report_name,
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["md", "txt"],
                src_bytes=report_bytes,
            )
            if not dest:
                status_note.value = "Save canceled."
            elif page.platform in (ft.PagePlatform.ANDROID, ft.PagePlatform.IOS):
                status_note.value = f"Saved {report_name} to the folder you selected!"
            else:
                saved = save_incident_report(state["last_report_md"], dest)
                status_note.value = f"Report saved: {saved.name}"
        except Exception as exc:
            saved = save_incident_report(state["last_report_md"])
            status_note.value = f"Saved to private storage ({saved.name}): {exc}"
        page.update()

    def on_clear(_e: ft.ControlEvent) -> None:
        input_field.value = ""
        details_card.visible = False
        save_report_btn.disabled = True
        state["last_report_md"] = ""
        verdict_icon.icon = ft.Icons.SHIELD_OUTLINED
        verdict_icon.color = ACCENT_BLUE
        verdict_heading.value = "Ready to Check"
        verdict_heading.color = TEXT_MAIN
        verdict_tagline.value = (
            "Paste a message, point your camera at a QR code, or pick a screenshot. Links are never opened."
        )
        verdict_card.border = ft.Border.all(2, "#334155")
        score_bar.value = 0
        cause_badge.value = ""
        summary_text.value = ""
        status_note.value = ""
        page.update()

    check_btn = ft.Button(
        content="Check This Message",
        icon=ft.Icons.SHIELD_OUTLINED,
        bgcolor="#0284C7",
        color=TEXT_MAIN,
        height=48,
        on_click=on_check_text,
    )
    camera_btn = ft.Button(
        content="Scan QR / Notice with Camera",
        icon=ft.Icons.QR_CODE_SCANNER,
        bgcolor="#0F766E",
        color=TEXT_MAIN,
        height=48,
        on_click=on_open_camera,
    )
    photo_btn = ft.Button(
        content="Pick Saved Screenshot / Photo",
        icon=ft.Icons.PHOTO_LIBRARY_OUTLINED,
        bgcolor="#334155",
        color=TEXT_MAIN,
        height=46,
        on_click=on_scan_photo,
    )
    clear_btn = ft.TextButton(content="Clear & Start Over", on_click=on_clear)
    save_report_btn.on_click = on_save_report

    settings_btn = ft.IconButton(
        icon=ft.Icons.SETTINGS_OUTLINED,
        icon_color=TEXT_MUTED,
        tooltip="Optional API Keys",
        on_click=_open_settings,
    )

    page.add(
        ft.SafeArea(
            expand=True,
            minimum_padding=16,
            content=ft.Column(
                expand=True,
                scroll=ft.ScrollMode.AUTO,
                spacing=14,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                controls=[
                    ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            ft.Column(
                                spacing=2,
                                expand=True,
                                controls=[
                                    ft.Text("ScamShield", size=28, weight=ft.FontWeight.BOLD, color=TEXT_MAIN),
                                    ft.Text(
                                        "Check texts, links, and QR codes before you tap.",
                                        size=13,
                                        color=TEXT_MUTED,
                                    ),
                                    keys_badge,
                                ],
                            ),
                            settings_btn,
                        ],
                    ),
                    input_field,
                    ft.Column(spacing=2, controls=[live_switch, ai_switch]),
                    check_btn,
                    camera_btn,
                    photo_btn,
                    loading_row,
                    verdict_card,
                    details_card,
                    save_report_btn,
                    ft.Row(alignment=ft.MainAxisAlignment.SPACE_BETWEEN, controls=[status_note, clear_btn]),
                ],
            ),
        )
    )


if __name__ == "__main__":
    ft.run(main)