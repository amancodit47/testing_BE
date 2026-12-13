"""OpenCV + Pillow + optional OCR website screenshot visual analyzer.

Visual similarity or login-form layout alone is supporting evidence only and never
sufficient proof of fraud without domain, URL, or content corroboration.
"""

from __future__ import annotations

import base64
import io
import time
from typing import Any

import cv2
import numpy as np
from PIL import Image

from app.services.brand_intelligence import detect_brand_mismatches


MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024
_IMAGE_MAGIC = (
    ("image/png", b"\x89PNG\r\n\x1a\n"),
    ("image/jpeg", b"\xff\xd8\xff"),
    ("image/webp", b"RIFF"),
)
_BRAND_WORDS = ("paypal", "amazon", "microsoft", "apple", "google", "facebook", "instagram", "linkedin", "netflix")


def decode_validated_image(image_base64: str) -> tuple[bytes, str]:
    raw = (image_base64 or "").strip()
    if raw.startswith("data:"):
        header, _, payload = raw.partition(",")
        if ";base64" not in header.lower():
            raise ValueError("Image data URI must be base64 encoded.")
        raw = payload
    if not raw or len(raw) > (MAX_SCREENSHOT_BYTES * 4 // 3) + 64:
        raise ValueError("Screenshot payload is empty or exceeds the 5 MB limit.")
    try:
        data = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 screenshot payload.") from exc
    if not data or len(data) > MAX_SCREENSHOT_BYTES:
        raise ValueError("Screenshot must be between 1 byte and 5 MB.")

    mime = None
    for candidate, sig in _IMAGE_MAGIC:
        if candidate == "image/webp":
            if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
                mime = candidate
                break
        elif data.startswith(sig):
            mime = candidate
            break
    if not mime:
        raise ValueError("Unsupported image format. Upload PNG, JPEG, or WebP.")
    return data, mime


def _run_ocr(pil_img: Image.Image) -> tuple[str, str]:
    try:
        import pytesseract  # type: ignore
        text = pytesseract.image_to_string(pil_img, timeout=4)
        return " ".join(text.split())[:3000], "pytesseract"
    except Exception:
        return "", "unavailable"


def analyze_screenshot(
    image_base64: str,
    claimed_url: str | None = None,
    ocr_text_override: str | None = None,
) -> dict[str, Any]:
    start = time.perf_counter()
    raw_bytes, mime_type = decode_validated_image(image_base64)
    pil_img = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
    rgb = np.asarray(pil_img)
    height, width = rgb.shape[:2]

    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    edges = cv2.Canny(gray, 60, 150)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    img_area = max(1, height * width)
    input_boxes = 0
    card_boxes = 0
    for cnt in contours[:400]:
        _x, _y, w, h = cv2.boundingRect(cnt)
        area = w * h
        if area < img_area * 0.002:
            continue
        aspect = w / max(1, h)
        if 3.0 <= aspect <= 18.0 and 18 <= h <= 85 and w >= 120:
            input_boxes += 1
        elif 0.5 <= aspect <= 2.2 and area >= img_area * 0.04:
            card_boxes += 1

    login_ui_likely = input_boxes >= 2 or (input_boxes >= 1 and card_boxes >= 1)
    ocr_text, ocr_engine = _run_ocr(pil_img)
    if ocr_text_override:
        ocr_text = " ".join(ocr_text_override.split())[:3000]
        ocr_engine = "supplied_transcript" if ocr_engine == "unavailable" else f"{ocr_engine}+supplied"

    lower_ocr = ocr_text.lower()
    detected_brands = [b for b in _BRAND_WORDS if b in lower_ocr]
    brand_mismatches = detect_brand_mismatches(detected_brands, claimed_url) if (detected_brands and claimed_url) else []

    visual_score = 0.0
    reasons: list[str] = []
    if login_ui_likely:
        visual_score += 20.0
        reasons.append(f"OpenCV UI geometry detected {input_boxes} credential-input-like field(s) inside login layout.")
    if any(kw in lower_ocr for kw in ("password", "sign in", "log in", "verify", "otp", "pin")):
        visual_score += 20.0
        reasons.append("Screenshot text includes authentication or verification prompts.")
    if brand_mismatches:
        visual_score += 28.0
        reasons.append(brand_mismatches[0]["reason"])
    elif detected_brands:
        visual_score += 10.0
        reasons.append(f"Screenshot references brand ({detected_brands[0]}); domain correlation is required before concluding impersonation.")
    if not ocr_text:
        reasons.append("OCR transcript unavailable on host; evaluated structural UI layout via OpenCV.")

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    return {
        "visual_risk_score": round(min(100.0, visual_score), 2),
        "confidence": 0.75 if ocr_text else 0.45,
        "mime_type": mime_type,
        "resolution": f"{width}x{height}",
        "input_boxes_detected": input_boxes,
        "card_containers_detected": card_boxes,
        "login_ui_likely": login_ui_likely,
        "ocr_engine": ocr_engine,
        "ocr_excerpt": ocr_text[:280],
        "detected_brands": detected_brands,
        "brand_mismatches": brand_mismatches,
        "reasons": reasons,
        "caveat": "Visual similarity or login-form detection alone is supporting evidence only and never proof of fraud.",
        "latency_ms": elapsed_ms,
    }
