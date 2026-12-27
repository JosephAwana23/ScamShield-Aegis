"""Pure-stdlib HTTPS client for calling the ScamShield-Aegis Relay Server."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from ai_explainer import _get_ssl_context, redact_pii

# Once you deploy relay_server.py (e.g., on Render or Cloud Run), paste your
# public HTTPS URL here before rebuilding the Android APK:
# Example: DEFAULT_RELAY_URL = "https://scamshield-relay.onrender.com"
DEFAULT_RELAY_URL = "https://scamshield-aegis-relay.onrender.com/"

try:
    from relay_token_local import RELAY_TOKEN as _LOCAL_TOKEN
except ImportError:
    _LOCAL_TOKEN = ""

DEFAULT_RELAY_TOKEN = _LOCAL_TOKEN


def _post_json(
    base_url: str,
    endpoint: str,
    body: Dict[str, Any],
    *,
    app_token: str = "",
    timeout: float = 70.0,
) -> Dict[str, Any]:
    url = base_url.rstrip("/") + endpoint
    headers = {"Content-Type": "application/json", "User-Agent": "ScamShield-Aegis-Mobile/1.3"}
    if app_token:
        headers["X-ScamShield-Token"] = app_token

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_context()) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = json.loads(exc.read().decode("utf-8"))
            detail = str(err_body.get("detail", ""))
        except Exception:
            detail = exc.reason or f"HTTP {exc.code}"
        raise RuntimeError(f"Relay HTTP {exc.code}: {detail}") from exc


def assist_message_via_relay(
    base_url: str,
    *,
    raw_text: str,
    local_res: Any,
    enable_live: bool,
    use_ai: bool,
    app_token: str = "",
) -> Tuple[Any, str, str]:
    """Send PII-redacted text + extracted URLs to the relay and merge threat intel."""
    safe_text, _ = redact_pii(raw_text)
    data = _post_json(
        base_url,
        "/v1/assist",
        {
            "redacted_text": safe_text[:8000],
            "urls": list(local_res.extracted_urls[:3]),
            "local_score": int(local_res.score),
            "local_reasons": list(local_res.reasons),
            "local_next_steps": list(local_res.next_steps),
            "local_flags": list(local_res.technical_flags),
            "enable_live": enable_live,
            "use_ai": use_ai,
        },
        app_token=app_token,
    )

    url_objs = [
        SimpleNamespace(
            defanged_url=u.get("defanged_url", ""),
            live_enrichment=u.get("live_enrichment") or {},
        )
        for u in data.get("url_results", [])
    ]

    merged = SimpleNamespace(
        score=int(data["score"]),
        verdict=str(data["verdict"]),
        verdict_label=str(data["verdict_label"]),
        reasons=list(data.get("reasons", [])),
        next_steps=list(data.get("next_steps", [])),
        technical_flags=list(data.get("technical_flags", [])),
        extracted_urls=list(local_res.extracted_urls),
        extracted_emails=list(local_res.extracted_emails),
        extracted_phones=list(local_res.extracted_phones),
        unicode_issues=list(getattr(local_res, "unicode_issues", [])),
        url_results=url_objs,
    )
    return merged, str(data.get("ai_summary", "")), str(data.get("ai_source", "relay"))


def scan_image_via_relay(
    base_url: str,
    image_path: Path | str,
    *,
    enable_live: bool,
    use_ai: bool,
    app_token: str = "",
) -> Tuple[Any, Dict[str, Any], str, str]:
    """Send a screenshot/QR photo over HTTPS to the relay for OpenCV QR + Gemini OCR + TI."""
    p = Path(image_path)
    raw = p.read_bytes()
    if len(raw) > 5 * 1024 * 1024:
        raise ValueError("Image is larger than the 5 MB mobile relay limit.")

    data = _post_json(
        base_url,
        "/v1/scan-image",
        {
            "filename": p.name,
            "image_b64": base64.b64encode(raw).decode("ascii"),
            "enable_live": enable_live,
            "use_ai": use_ai,
        },
        app_token=app_token,
        timeout=75.0
    )

    url_objs = [
        SimpleNamespace(
            defanged_url=u.get("defanged_url", ""),
            live_enrichment=u.get("live_enrichment") or {},
        )
        for u in data.get("url_results", [])
    ]

    analysis = SimpleNamespace(
        score=int(data["score"]),
        verdict=str(data["verdict"]),
        verdict_label=str(data["verdict_label"]),
        reasons=list(data.get("reasons", [])),
        next_steps=list(data.get("next_steps", [])),
        technical_flags=list(data.get("technical_flags", [])),
        extracted_urls=list(data.get("extracted_urls", [])),
        extracted_emails=list(data.get("extracted_emails", [])),
        extracted_phones=list(data.get("extracted_phones", [])),
        unicode_issues=[],
        url_results=url_objs,
    )
    return analysis, data, str(data.get("ai_summary", "")), str(data.get("ai_source", "relay"))