"""ScamShield-Aegis Safe Screenshot, Photo & QR Code ("Quishing") Scanner.

Never opens, renders, or executes decoded URLs or QR payloads.
Uses pure Python standard library for file validation, hashing, and Gemini Vision REST OCR.
Optional local QR decoding uses opencv-python-headless (recommended on Windows) or pyzbar + Pillow.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ai_explainer import DEFAULT_GEMINI_MODELS, _get_ssl_context, load_dotenv_file
from scam_analyzer import ScamAnalysisResult, analyze_message
from url_scanner import defang_url

MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MB safety limit

_RISKY_QR_SCHEME_RE = re.compile(
    r"^(?:bitcoin|ethereum|litecoin|upi|smsto|sms|tel|javascript|data|file):",
    flags=re.IGNORECASE,
)

_OCR_PROMPT = (
    "You are a forensic text extractor for a cybersecurity scam checker. "
    "Transcribe ALL visible text, sender names, phone numbers, email addresses, and web links/URLs "
    "from this image verbatim as plain text. Do not summarize, translate, or add commentary. "
    "If you see a QR code in the image, do NOT guess or invent its URL — simply add the exact "
    "marker [QR_CODE_VISIBLE] on its own line at the very end. "
    "If there is no readable text and no QR code, reply with [NO_TEXT_FOUND]."
)


@dataclass
class MediaScanResult:
    image_path: str
    image_sha256: str
    mime_type: str
    file_size_bytes: int
    qr_payloads_defanged: List[str] = field(default_factory=list)
    qr_engine: str = "none"
    extracted_text: str = ""
    ocr_source: str = "none"
    qr_visually_spotted: bool = False
    combined_input: str = ""
    warnings: List[str] = field(default_factory=list)
    analysis: ScamAnalysisResult = field(
        default_factory=lambda: ScamAnalysisResult(
            score=0, verdict="Low Risk", verdict_label="Safe-looking"
        )
    )

    def to_dict(self) -> Dict[str, object]:
        return {
            "image_path": self.image_path,
            "image_sha256": self.image_sha256,
            "mime_type": self.mime_type,
            "file_size_bytes": self.file_size_bytes,
            "qr_payloads_defanged": self.qr_payloads_defanged,
            "qr_engine": self.qr_engine,
            "extracted_text": self.extracted_text,
            "ocr_source": self.ocr_source,
            "qr_visually_spotted": self.qr_visually_spotted,
            "warnings": self.warnings,
            "analysis": self.analysis.to_dict(),
        }


def detect_image_mime(data: bytes) -> Optional[str]:
    """Validate supported image types via magic bytes (Python 3.13 safe, no imghdr)."""
    if len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data.startswith(b"BM"):
        return "image/bmp"
    return None


def _defang_qr_payload(payload: str) -> str:
    """Safely defang URLs inside QR payloads so nothing clickable is displayed or logged."""
    s = payload.strip()
    if not s:
        return ""
    if re.match(r"^(?:https?://|www\.)", s, flags=re.IGNORECASE):
        return defang_url(s)
    return re.sub(
        r"https?://[^\s<>\"')]+",
        lambda m: defang_url(m.group(0)),
        s,
        flags=re.IGNORECASE,
    )


def decode_qr_codes(image_path: Path) -> Tuple[List[str], str]:
    """Decode QR payloads locally without opening or following any URLs."""
    payloads: List[str] = []

    # 1. Preferred on Windows/cross-platform: opencv-python-headless (no native zbar DLL required)
    try:
        import cv2
        import numpy as np

        raw = np.frombuffer(image_path.read_bytes(), dtype=np.uint8)
        img = cv2.imdecode(raw, cv2.IMREAD_COLOR)
        if img is not None:
            detector = cv2.QRCodeDetector()
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

            # Build progressive fallback views (handles small thumbnails, faint scans, and dark-mode inverted QRs)
            candidates = [img, gray]
            h, w = gray.shape[:2]
            if min(h, w) < 600:
                upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
                candidates.append(upscaled)
                _, otsu = cv2.threshold(upscaled, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                candidates.append(otsu)
                candidates.append(cv2.bitwise_not(upscaled))
            else:
                _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                candidates.append(otsu)
                candidates.append(cv2.bitwise_not(gray))

            for frame in candidates:
                try:
                    ok, decoded_info, _, _ = detector.detectAndDecodeMulti(frame)
                    if ok and decoded_info:
                        for item in decoded_info:
                            val = str(item).strip()
                            if val and val not in payloads:
                                payloads.append(val)
                except Exception:
                    pass
                if not payloads:
                    val, _, _ = detector.detectAndDecode(frame)
                    val = str(val or "").strip()
                    if val:
                        payloads.append(val)
                if payloads:
                    break

            return payloads, "opencv-offline"
    except ImportError:
        pass
    except Exception as exc:
        return [], f"opencv-error ({type(exc).__name__})"

    # 2. Fallback: pyzbar + Pillow
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode as zbar_decode

        with Image.open(image_path) as pil_img:
            for obj in zbar_decode(pil_img):
                val = obj.data.decode("utf-8", errors="replace").strip()
                if val and val not in payloads:
                    payloads.append(val)
        return payloads, "pyzbar-offline"
    except ImportError:
        pass
    except Exception as exc:
        return [], f"pyzbar-error ({type(exc).__name__})"

    return [], "unavailable (install opencv-python-headless for offline QR decoding)"


def _call_gemini_vision_rest(
    raw_bytes: bytes, mime_type: str, api_key: str, model: str, timeout: float = 25.0
) -> str:
    """Send an image to Gemini REST multimodal endpoint using pure stdlib urllib."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    b64_img = base64.b64encode(raw_bytes).decode("ascii")
    payload = json.dumps({
        "contents": [
            {
                "parts": [
                    {"text": _OCR_PROMPT},
                    {"inlineData": {"mimeType": mime_type, "data": b64_img}},
                ]
            }
        ],
        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2048},
    }).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_context()) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        candidates = data.get("candidates", [])
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            visible_parts = [p.get("text", "") for p in parts if not p.get("thought")]
            text = "".join(visible_parts).strip()
            if text:
                return text
            finish = candidates[0].get("finishReason", "UNKNOWN")
            raise RuntimeError(f"Empty OCR text (finishReason={finish})")
        block = data.get("promptFeedback", {}).get("blockReason", "NO_CANDIDATES")
        raise RuntimeError(f"No OCR candidates ({block})")


def _try_local_tesseract_ocr(image_path: Path) -> Optional[str]:
    """Optional offline OCR fallback if pytesseract + Pillow + Tesseract binary are installed."""
    try:
        import pytesseract
        from PIL import Image

        with Image.open(image_path) as img:
            return pytesseract.image_to_string(img).strip()
    except Exception:
        return None


def extract_text_from_image(
    image_path: Path,
    mime_type: str,
    raw_bytes: bytes,
    provider: str = "auto",
) -> Tuple[str, str, bool]:
    """Extract visible text/URLs from a screenshot or photo.

    provider: "auto" | "gemini" | "none"
    Returns: (extracted_text, source_label, qr_visually_spotted)
    """
    load_dotenv_file()

    if provider == "none":
        local_text = _try_local_tesseract_ocr(image_path)
        if local_text is not None:
            return local_text, "tesseract-offline", False
        return "", "offline (AI OCR disabled)", False

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    configured_gemini = os.getenv("GEMINI_MODEL", "").strip()
    gemini_models = [configured_gemini] if configured_gemini else list(DEFAULT_GEMINI_MODELS)
    last_err = ""

    if provider in ("auto", "gemini"):
        if not api_key or api_key == "your_gemini_api_key_here":
            last_err = "no GEMINI_API_KEY in .env"
        else:
            for model in gemini_models:
                try:
                    raw_out = _call_gemini_vision_rest(raw_bytes, mime_type, api_key, model)
                    qr_spotted = "[QR_CODE_VISIBLE]" in raw_out
                    cleaned = raw_out.replace("[QR_CODE_VISIBLE]", "").replace("[NO_TEXT_FOUND]", "").strip()
                    return cleaned, f"gemini-vision:{model}", qr_spotted
                except urllib.error.HTTPError as exc:
                    last_err = f"HTTP {exc.code} on {model}"
                except Exception as exc:
                    last_err = f"{type(exc).__name__} on {model}"

    local_text = _try_local_tesseract_ocr(image_path)
    if local_text is not None:
        return local_text, "tesseract-offline", False

    note = f"unavailable ({last_err})" if last_err else "unavailable"
    return "", note, False


def _recompute_verdict(analysis: ScamAnalysisResult) -> None:
    analysis.score = max(0, min(100, analysis.score))
    if analysis.score >= 65:
        analysis.verdict = "High Risk"
        analysis.verdict_label = "Likely Scam"
    elif analysis.score >= 30:
        analysis.verdict = "Caution"
        analysis.verdict_label = "Be Careful"
    else:
        analysis.verdict = "Low Risk"
        analysis.verdict_label = "Safe-looking"


def scan_image(
    image_path: Path | str,
    *,
    enable_live: bool = True,
    ocr_provider: str = "auto",
) -> MediaScanResult:
    """Safely inspect a screenshot, photo, or QR code image without opening links."""
    path = Path(image_path)
    if not path.is_file():
        raise FileNotFoundError(f"Image file not found: {path}")

    size = path.stat().st_size
    if size == 0:
        raise ValueError("Image file is empty.")
    if size > MAX_IMAGE_BYTES:
        raise ValueError(f"Image exceeds the {MAX_IMAGE_BYTES // (1024 * 1024)} MB safety limit.")

    raw_bytes = path.read_bytes()
    mime_type = detect_image_mime(raw_bytes)
    if not mime_type:
        raise ValueError("Unsupported or invalid image file. Use PNG, JPG/JPEG, WEBP, GIF, or BMP.")

    image_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    warnings: List[str] = []

    # 1. Offline QR code decoding
    qr_raw_payloads, qr_engine = decode_qr_codes(path)
    qr_defanged = [_defang_qr_payload(p) for p in qr_raw_payloads]

    # 2. Screenshot / photo text extraction
    ocr_text, ocr_source, qr_spotted = extract_text_from_image(
        path, mime_type, raw_bytes, provider=ocr_provider
    )

    if qr_spotted and not qr_raw_payloads:
        if qr_engine.startswith("unavailable"):
            warnings.append(
                "A QR code was spotted in this image, but no offline QR decoder is installed. "
                "Run 'pip install opencv-python-headless' to safely decode QR links locally."
            )
        else:
            warnings.append(
                "A QR code appears to be visible in this image, but it was too blurry, angled, or cropped to decode."
            )

    # 3. Combine extracted text + QR payloads for unified threat analysis
    parts: List[str] = []
    if ocr_text:
        parts.append(ocr_text)
    for payload in qr_raw_payloads:
        if payload not in ocr_text:
            parts.append(payload)
    combined_input = "\n".join(parts).strip()

    if not combined_input:
        reason_lines = list(warnings) if warnings else [
            "No readable text or decodable QR code was found in this image."
        ]
        if ocr_source.startswith("offline") and qr_engine.startswith("unavailable"):
            reason_lines.append(
                "Install 'opencv-python-headless' for offline QR scanning or enable AI OCR to read screenshots."
            )
        analysis = ScamAnalysisResult(
            score=0,
            verdict="Low Risk",
            verdict_label="Safe-looking",
            reasons=reason_lines,
            next_steps=[
                "Crop closer to the suspicious text or QR code and try scanning again.",
                "Never scan unknown QR codes directly with your phone camera if you are unsure who placed them.",
            ],
        )
        return MediaScanResult(
            image_path=str(path),
            image_sha256=image_sha256,
            mime_type=mime_type,
            file_size_bytes=size,
            qr_payloads_defanged=qr_defanged,
            qr_engine=qr_engine,
            extracted_text=ocr_text,
            ocr_source=ocr_source,
            qr_visually_spotted=qr_spotted,
            combined_input=combined_input,
            warnings=warnings,
            analysis=analysis,
        )

    analysis = analyze_message(combined_input, enable_live_urls=enable_live)

    # 4. QR-specific ("quishing") & risky action scheme checks
    if qr_raw_payloads:
        risky_schemes = [p for p in qr_raw_payloads if _RISKY_QR_SCHEME_RE.match(p)]
        if risky_schemes:
            analysis.score += 30
            analysis.reasons.append(
                "This QR code triggers a direct payment, crypto, phone, or SMS action rather than a normal webpage."
            )
            if "QR_RISKY_ACTION_SCHEME" not in analysis.technical_flags:
                analysis.technical_flags.append("QR_RISKY_ACTION_SCHEME")

        has_suspicious_qr_context = (
            analysis.score >= 20
            or any(ur.score >= 20 for ur in analysis.url_results)
        )
        if has_suspicious_qr_context and not risky_schemes:
            analysis.score += 15
            analysis.reasons.append(
                "Contains a QR code ('quishing') hiding a suspicious link or scam lure — "
                "scammers use QR codes to bypass normal text and email filters."
            )
            if "QUISHING_QR_LINK" not in analysis.technical_flags:
                analysis.technical_flags.append("QUISHING_QR_LINK")

        _recompute_verdict(analysis)

        qr_tip = "Do not scan or open this QR code with your phone camera; type the official company website yourself instead."
        if analysis.verdict in ("High Risk", "Caution") and qr_tip not in analysis.next_steps:
            analysis.next_steps.insert(1, qr_tip)

    return MediaScanResult(
        image_path=str(path),
        image_sha256=image_sha256,
        mime_type=mime_type,
        file_size_bytes=size,
        qr_payloads_defanged=qr_defanged,
        qr_engine=qr_engine,
        extracted_text=ocr_text,
        ocr_source=ocr_source,
        qr_visually_spotted=qr_spotted,
        combined_input=combined_input,
        warnings=warnings,
        analysis=analysis,
    )