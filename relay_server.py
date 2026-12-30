"""ScamShield-Aegis Privacy-Safe Backend Relay (FastAPI).

Holds optional threat-intelligence and Gemini API keys strictly in server
environment variables so mobile users get full protection with zero setup
and zero secrets bundled in the APK.

Security guardrails:
- Sliding-window per-IP rate limits (default: 15/hour, 40/day)
- Strict payload size limits (text <= 8 KB, image <= 5 MB)
- Stage 1 prompt-injection blocker (OWASP LLM01 / MITRE ATLAS AML.T0051)
- Defense-in-depth PII redaction on all incoming text
- Zero disk retention for uploaded screenshots (wiped immediately)
"""

from __future__ import annotations

import base64
from collections import defaultdict, deque
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlparse


from fastapi import FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ai_explainer import detect_prompt_injection, explain_with_ai, load_dotenv_file, redact_pii
from media_scanner import detect_image_mime, scan_image
from scam_analyzer import analyze_message
from url_scanner import defang_url, scan_url

load_dotenv_file()

MAX_TEXT_CHARS = 8000
MAX_URLS_PER_SCAN = 3
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB decoded limit

LIMIT_PER_HOUR = int(os.getenv("RELAY_LIMIT_PER_HOUR", "15"))
LIMIT_PER_DAY = int(os.getenv("RELAY_LIMIT_PER_DAY", "40"))
RELAY_APP_TOKEN = os.getenv("RELAY_APP_TOKEN", "").strip()

app = FastAPI(title="ScamShield-Aegis Relay", version="1.3.0")

PWA_DIR = Path(__file__).parent / "pwa"
if PWA_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=PWA_DIR), name="static")
_rate_lock = threading.Lock()
_hits_by_ip: Dict[str, Deque[float]] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "").strip()
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _enforce_limits(
    request: Request,
    app_token: Optional[str],
    *,
    require_token: bool = True,
) -> None:
    if require_token:
        if RELAY_APP_TOKEN and (app_token or "").strip() != RELAY_APP_TOKEN:
            raise HTTPException(status_code=401, detail="Unauthorized client.")
    else:
        # Block cross-site abuse while allowing your own PWA domain & localhost
        origin = request.headers.get("origin", "").strip()
        if origin:
            origin_host = (urlparse(origin).netloc or "").lower()
            allowed_hosts = {
                (request.headers.get("host") or "").strip().lower(),
                (request.headers.get("x-forwarded-host") or "").split(",")[0].strip().lower(),
            }
            allowed_hosts.discard("")
            if origin_host and allowed_hosts and origin_host not in allowed_hosts:
                raise HTTPException(status_code=403, detail="Cross-origin requests are not allowed.")

    ip = _client_ip(request)
    now = time.time()
    day_cutoff = now - 86400.0
    hour_cutoff = now - 3600.0

    with _rate_lock:
        q = _hits_by_ip[ip]
        while q and q[0] < day_cutoff:
            q.popleft()
        hour_count = sum(1 for ts in q if ts >= hour_cutoff)
        if hour_count >= LIMIT_PER_HOUR:
            raise HTTPException(
                status_code=429,
                detail="Hourly scan limit reached. Built-in offline protection still works right away.",
            )
        if len(q) >= LIMIT_PER_DAY:
            raise HTTPException(
                status_code=429,
                detail="Daily scan limit reached. Try again tomorrow or add your own free API keys in Settings.",
            )
        q.append(now)


def _score_to_verdict(score: int) -> tuple[str, str]:
    if score >= 65:
        return "High Risk", "Likely Scam"
    if score >= 30:
        return "Caution", "Be Careful"
    return "Low Risk", "Safe-looking"


class AssistRequest(BaseModel):
    redacted_text: str = Field(..., max_length=MAX_TEXT_CHARS)
    urls: List[str] = Field(default_factory=list, max_length=MAX_URLS_PER_SCAN)
    local_score: int = Field(default=0, ge=0, le=100)
    local_reasons: List[str] = Field(default_factory=list)
    local_next_steps: List[str] = Field(default_factory=list)
    local_flags: List[str] = Field(default_factory=list)
    enable_live: bool = True
    use_ai: bool = True


class ImageScanRequest(BaseModel):
    filename: str = Field(default="screenshot.png", max_length=120)
    image_b64: str = Field(..., max_length=7_500_000)
    enable_live: bool = True
    use_ai: bool = True


class PWAScanRequest(BaseModel):
    content: str = Field(..., max_length=MAX_TEXT_CHARS)
    enable_live: bool = True
    use_ai: bool = True



@app.api_route("/", methods=["GET", "HEAD"])
def root():
    index_file = PWA_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {"service": "ScamShield-Aegis Relay", "status": "ok", "health": "/health"}




@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


@app.get("/health")
def health() -> Dict[str, Any]:
    def _has(name: str) -> bool:
        val = os.getenv(name, "").strip()
        return bool(val and not val.lower().startswith("your_"))

    return {
        "status": "ok",
        "version": "1.3.0",
        "feeds_active": {
            "gemini": _has("GEMINI_API_KEY"),
            "virustotal": _has("VIRUSTOTAL_API_KEY"),
            "google_safe_browsing": _has("GOOGLE_SAFE_BROWSING_API_KEY"),
            "urlhaus": _has("URLHAUS_AUTH_KEY"),
            "abuseipdb": _has("ABUSEIPDB_API_KEY"),
        },
        "limits": {"per_hour": LIMIT_PER_HOUR, "per_day": LIMIT_PER_DAY},
    }


@app.post("/v1/assist")
def assist_scan(
    payload: AssistRequest,
    request: Request,
    x_scamshield_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _enforce_limits(request, x_scamshield_token)

    safe_text, _ = redact_pii(payload.redacted_text)
    score = int(payload.local_score)
    reasons = list(payload.local_reasons)
    next_steps = list(payload.local_next_steps)
    flags = list(payload.local_flags)
    url_results_out: List[Dict[str, Any]] = []

    injection_hits = detect_prompt_injection(safe_text)
    if injection_hits:
        score += 35
        if "PROMPT_INJECTION_ATTEMPT" not in flags:
            flags.append("PROMPT_INJECTION_ATTEMPT")
        for rule_name in injection_hits:
            tag = f"LLM01_{rule_name}"
            if tag not in flags:
                flags.append(tag)
        reasons.insert(
            0,
            f"AI manipulation / prompt injection pattern detected ({', '.join(injection_hits)}). "
            "AI summary was bypassed for safety.",
        )

    if payload.enable_live and payload.urls:
        for raw_url in payload.urls[:MAX_URLS_PER_SCAN]:
            offline_res = scan_url(raw_url, enable_live=False)
            live_res = scan_url(raw_url, enable_live=True)

            # Add only the live threat-intel delta so offline URL points are never double-counted
            delta = max(0, live_res.score - offline_res.score)
            score += delta

            offline_flag_set = set(offline_res.technical_flags)
            for f in live_res.technical_flags:
                if f not in offline_flag_set:
                    prefixed = f"URL_{f}"
                    if prefixed not in flags:
                        flags.append(prefixed)

            offline_reason_set = set(offline_res.reasons)
            for r in live_res.reasons:
                if r not in offline_reason_set:
                    formatted = f"Suspicious link found ({live_res.defanged_url}): {r}"
                    if formatted not in reasons:
                        reasons.append(formatted)

            url_results_out.append({
                "defanged_url": live_res.defanged_url,
                "registrable_domain": live_res.registrable_domain,
                "score": live_res.score,
                "verdict": live_res.verdict,
                "live_enrichment": live_res.live_enrichment,
            })

    score = max(0, min(100, score))
    verdict, verdict_label = _score_to_verdict(score)

    if score >= 30:
        reasons = [r for r in reasons if not r.startswith("No common scam wording")]
        next_steps = [s for s in next_steps if not s.startswith("This looks low-risk")]
        urgent_step = "Stop and do NOT open this link, sign in, or share personal information."
        if urgent_step not in next_steps:
            next_steps.insert(0, urgent_step)

    provider = "auto" if payload.use_ai else "none"
    summary, ai_src = explain_with_ai(
        safe_text, verdict, score, reasons, next_steps, provider=provider, flags=flags
    )

    return {
        "score": score,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "reasons": reasons,
        "next_steps": next_steps,
        "technical_flags": flags,
        "url_results": url_results_out,
        "ai_summary": summary,
        "ai_source": f"relay:{ai_src}",
    }


def _run_image_scan(payload: ImageScanRequest) -> Dict[str, Any]:
    try:
        raw_bytes = base64.b64decode(payload.image_b64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 image data.")

    if not raw_bytes or len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image must be under 5 MB.")

    mime = detect_image_mime(raw_bytes)
    if not mime:
        raise HTTPException(status_code=400, detail="Unsupported image format. Use PNG, JPG, WEBP, GIF, or BMP.")

    ext = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/gif": ".gif", "image/bmp": ".bmp"}.get(mime, ".png")
    provider = "auto" if payload.use_ai else "none"

    with tempfile.TemporaryDirectory() as tmp:
        img_path = Path(tmp) / f"upload{ext}"
        img_path.write_bytes(raw_bytes)
        media_res = scan_image(img_path, enable_live=payload.enable_live, ocr_provider=provider)

    res = media_res.analysis
    safe_combined, _ = redact_pii(media_res.combined_input or payload.filename)

    injection_hits = detect_prompt_injection(safe_combined)
    if injection_hits:
        res.score = min(100, res.score + 35)
        res.verdict, res.verdict_label = _score_to_verdict(res.score)
        if "PROMPT_INJECTION_ATTEMPT" not in res.technical_flags:
            res.technical_flags.append("PROMPT_INJECTION_ATTEMPT")
        for rule_name in injection_hits:
            tag = f"LLM01_{rule_name}"
            if tag not in res.technical_flags:
                res.technical_flags.append(tag)
        res.reasons = [r for r in res.reasons if not r.startswith("No common scam wording")]
        res.reasons.insert(
            0,
            f"Hidden AI manipulation / prompt injection text detected in image ({', '.join(injection_hits)}). "
            "AI summary was bypassed for safety.",
        )
        res.next_steps = [s for s in res.next_steps if not s.startswith("This looks low-risk")]
        urgent_step = "Stop and do NOT open this link, sign in, or share personal information."
        if urgent_step not in res.next_steps:
            res.next_steps.insert(0, urgent_step)

    summary, ai_src = explain_with_ai(
        safe_combined,
        res.verdict,
        res.score,
        res.reasons,
        res.next_steps,
        provider=provider,
        flags=res.technical_flags,
    )

    return {
        "image_sha256": media_res.image_sha256,
        "mime_type": media_res.mime_type,
        "qr_engine": media_res.qr_engine,
        "ocr_source": media_res.ocr_source,
        "qr_payloads_defanged": media_res.qr_payloads_defanged,
        "warnings": media_res.warnings,
        "combined_input_redacted": safe_combined,
        "score": res.score,
        "verdict": res.verdict,
        "verdict_label": res.verdict_label,
        "reasons": res.reasons,
        "next_steps": res.next_steps,
        "technical_flags": res.technical_flags,
        "extracted_urls": [defang_url(u) for u in res.extracted_urls],
        "extracted_emails": res.extracted_emails,
        "extracted_phones": res.extracted_phones,
        "url_results": [
            {
                "defanged_url": ur.defanged_url,
                "live_enrichment": ur.live_enrichment,
            }
            for ur in res.url_results
        ],
        "ai_summary": summary,
        "ai_source": f"relay:{ai_src}",
    }


@app.post("/v1/scan-image")
def assist_image_scan(
    payload: ImageScanRequest,
    request: Request,
    x_scamshield_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _enforce_limits(request, x_scamshield_token, require_token=True)
    return _run_image_scan(payload)


@app.post("/api/scan-image")
async def pwa_image_scan(
    request: Request,
    file: UploadFile = File(...),
    x_scamshield_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _enforce_limits(request, x_scamshield_token, require_token=False)
    raw_bytes = await file.read()
    if not raw_bytes or len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image must be under 5 MB.")

    img_payload = ImageScanRequest(
        filename=file.filename or "screenshot.png",
        image_b64=base64.b64encode(raw_bytes).decode("ascii"),
        enable_live=True,
        use_ai=True,
    )
    result = _run_image_scan(img_payload)

    return {
        **result,
        "risk_level": f"{result['verdict']} ({result['score']}/100 - {result['verdict_label']})",
        "summary": result["ai_summary"],
    }

@app.post("/api/scan")
def pwa_text_scan(
    payload: PWAScanRequest,
    request: Request,
    x_scamshield_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _enforce_limits(request, x_scamshield_token, require_token=False)


    safe_text, _ = redact_pii(payload.content)
    res = analyze_message(safe_text, enable_live_urls=payload.enable_live)

    injection_hits = detect_prompt_injection(safe_text)
    if injection_hits:
        res.score = min(100, res.score + 35)
        res.verdict, res.verdict_label = _score_to_verdict(res.score)
        if "PROMPT_INJECTION_ATTEMPT" not in res.technical_flags:
            res.technical_flags.append("PROMPT_INJECTION_ATTEMPT")
        res.reasons.insert(
            0,
            f"AI manipulation / prompt injection pattern detected ({', '.join(injection_hits)}). "
            "AI summary was bypassed for safety.",
        )

    provider = "auto" if payload.use_ai else "none"
    ai_summary, ai_src = explain_with_ai(
        safe_text,
        res.verdict,
        res.score,
        res.reasons,
        res.next_steps,
        provider=provider,
        flags=res.technical_flags,
    )

    return {
        "risk_level": f"{res.verdict} ({res.score}/100 - {res.verdict_label})",
        "summary": ai_summary,
        "score": res.score,
        "verdict": res.verdict,
        "reasons": res.reasons,
        "next_steps": res.next_steps,
        "technical_flags": res.technical_flags,
        "unicode_issues": res.unicode_issues,
        "extracted_urls": [defang_url(u) for u in res.extracted_urls],
        "extracted_emails": res.extracted_emails,
        "extracted_phones": res.extracted_phones,
        "url_results": [
            {
                "defanged_url": ur.defanged_url,
                "registrable_domain": ur.registrable_domain,
                "score": ur.score,
                "verdict": ur.verdict,
                "live_enrichment": ur.live_enrichment,
            }
            for ur in res.url_results
        ],
        "ai_source": f"relay:{ai_src}",
    }


