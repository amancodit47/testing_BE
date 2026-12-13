"""Calibrated Ensemble Classifier & Explainable 0-100 Risk Scoring Engine.

Keeps `/api/v1/precheck` untouched while powering `/api/v1/analyze/complete` with:
- Real pipeline stage execution status and timings
- Distinct 0-100 composite risk score, risk_level (LOW/MEDIUM/HIGH/UNKNOWN), classification, and model_confidence
- Exact logit feature attributions without double-counting correlated signals
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from ml.inference.url_model import url_phishing_model
from ml.text_model.text_classifier import suspicious_text_classifier
from app.services.domain_intelligence import get_domain_intelligence
from app.services.risk_engine import calculate_security_risk
from app.services.search_url_policy import risk_features_for_url
from app.services.url_policy import is_trusted_loopback_url
from app.services.url_privacy import sanitize_url_for_analysis
from app.services.visual_analyzer import analyze_screenshot


def evaluate_complete_analysis(
    url: str | None = None,
    suspicious_text: str | None = None,
    image_base64: str | None = None,
    ocr_text_override: str | None = None,
) -> dict[str, Any]:
    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    timestamp = datetime.now(timezone.utc).isoformat()

    stages: list[dict[str, Any]] = []
    attributions: list[dict[str, Any]] = []
    reasons: list[str] = []
    individual_models: dict[str, Any] = {}

    safe_url: str | None = None
    url_pred: dict[str, Any] | None = None
    domain_intel: dict[str, Any] | None = None
    url_risk_result: dict[str, Any] | None = None
    text_result: dict[str, Any] | None = None
    visual_result: dict[str, Any] | None = None
    is_loopback = False

    # 1. URL Preprocessing
    t0 = time.perf_counter()
    if url and url.strip():
        raw_url = url.strip()
        if "://" not in raw_url:
            raw_url = f"https://{raw_url}"
        if is_trusted_loopback_url(raw_url):
            is_loopback = True
            safe_url = raw_url
            stages.append({"stage": "URL preprocessing", "status": "completed", "duration_ms": round((time.perf_counter() - t0) * 1000, 2), "detail": "Trusted local loopback destination."})
        else:
            safe_url = sanitize_url_for_analysis(raw_url)
            if not safe_url:
                stages.append({"stage": "URL preprocessing", "status": "failed", "duration_ms": round((time.perf_counter() - t0) * 1000, 2), "detail": "Invalid or malformed URL."})
                raise ValueError("Enter a valid HTTP or HTTPS URL without embedded credentials.")
            stages.append({"stage": "URL preprocessing", "status": "completed", "duration_ms": round((time.perf_counter() - t0) * 1000, 2), "detail": f"Sanitized URL for analysis ({len(safe_url)} chars)."})
    else:
        stages.append({"stage": "URL preprocessing", "status": "skipped", "duration_ms": 0.0, "detail": "No URL submitted."})

    # 2. NLP Text Analysis
    t1 = time.perf_counter()
    if suspicious_text and suspicious_text.strip():
        try:
            text_result = suspicious_text_classifier.predict(suspicious_text)
            individual_models["nlp_text_model"] = {
                "status": "completed",
                "phishing_probability": text_result["phishing_probability"],
                "label": text_result["label"],
                "sensitive_credential_lure": text_result["sensitive_credential_lure"],
                "urgency_detected": text_result["urgency_detected"],
                "embedded_urls": text_result["embedded_urls"],
            }
            attributions.extend(text_result["attributions"])
            reasons.extend(text_result["reasons"])
            stages.append({"stage": "NLP/Transformer analysis", "status": "completed", "duration_ms": round((time.perf_counter() - t1) * 1000, 2), "detail": f"TF-IDF + Logistic Regression scored p={text_result['phishing_probability']:.2f}."})
            # If no URL was directly entered, analyze first embedded URL from suspicious text
            if not safe_url and text_result["embedded_urls"]:
                safe_url = text_result["embedded_urls"][0]
        except Exception as exc:
            individual_models["nlp_text_model"] = {"status": "failed", "error": str(exc)}
            stages.append({"stage": "NLP/Transformer analysis", "status": "failed", "duration_ms": round((time.perf_counter() - t1) * 1000, 2), "detail": str(exc)})
    else:
        individual_models["nlp_text_model"] = {"status": "skipped"}
        stages.append({"stage": "NLP/Transformer analysis", "status": "skipped", "duration_ms": 0.0, "detail": "No text payload submitted."})

    # 3. Visual / Screenshot Analysis
    t2 = time.perf_counter()
    if image_base64 and image_base64.strip():
        try:
            visual_result = analyze_screenshot(
                image_base64=image_base64,
                claimed_url=safe_url,
                ocr_text_override=ocr_text_override,
            )
            individual_models["visual_cv_model"] = {
                "status": "completed",
                "visual_risk_score": visual_result["visual_risk_score"],
                "login_ui_likely": visual_result["login_ui_likely"],
                "ocr_engine": visual_result["ocr_engine"],
                "resolution": visual_result["resolution"],
                "detected_brands": visual_result["detected_brands"],
            }
            reasons.extend(visual_result["reasons"])
            stages.append({"stage": "Visual screenshot analysis", "status": "completed", "duration_ms": round((time.perf_counter() - t2) * 1000, 2), "detail": f"OpenCV UI check ({visual_result['resolution']}, OCR={visual_result['ocr_engine']})."})
        except ValueError as exc:
            raise exc
        except Exception as exc:
            individual_models["visual_cv_model"] = {"status": "failed", "error": str(exc)}
            stages.append({"stage": "Visual screenshot analysis", "status": "failed", "duration_ms": round((time.perf_counter() - t2) * 1000, 2), "detail": str(exc)})
    else:
        individual_models["visual_cv_model"] = {"status": "skipped"}
        stages.append({"stage": "Visual screenshot analysis", "status": "skipped", "duration_ms": 0.0, "detail": "No screenshot submitted."})

    # 4. Domain Reputation & URL ML Model
    t3 = time.perf_counter()
    if safe_url and not is_loopback:
        try:
            domain_intel = get_domain_intelligence(safe_url)
            stages.append({
                "stage": "Domain reputation analysis",
                "status": "completed",
                "duration_ms": round((time.perf_counter() - t3) * 1000, 2),
                "detail": f"Domain {domain_intel.get('domain') or 'unknown'} (age_risk={domain_intel.get('domain_age_risk')}).",
            })
        except Exception as exc:
            domain_intel = {
                "domain": "",
                "registration_available": False,
                "registration_date": None,
                "domain_age_days": None,
                "domain_age_risk": "UNKNOWN",
                "lookup_error": str(exc),
            }
            stages.append({"stage": "Domain reputation analysis", "status": "failed", "duration_ms": round((time.perf_counter() - t3) * 1000, 2), "detail": "RDAP lookup failed."})
    elif is_loopback:
        domain_intel = {
            "domain": "localhost",
            "registration_available": False,
            "registration_date": None,
            "domain_age_days": None,
            "domain_age_risk": "UNKNOWN",
            "lookup_error": "Loopback destination; RDAP skipped.",
        }
        stages.append({"stage": "Domain reputation analysis", "status": "completed", "duration_ms": 0.0, "detail": "Loopback excluded from RDAP."})
    else:
        domain_intel = {
            "domain": "",
            "registration_available": False,
            "registration_date": None,
            "domain_age_days": None,
            "domain_age_risk": "UNKNOWN",
            "lookup_error": "No URL available for domain lookup.",
        }
        stages.append({"stage": "Domain reputation analysis", "status": "skipped", "duration_ms": 0.0, "detail": "No URL available."})

    # 5. Ensemble Classification
    t4 = time.perf_counter()
    search_context = None
    if safe_url and not is_loopback:
        url_pred = url_phishing_model.predict_with_attribution(safe_url)
        scoring_features, search_context = risk_features_for_url(safe_url, url_pred["features"])
        url_risk_result = calculate_security_risk(url_pred, domain_intel, scoring_features=scoring_features)
        individual_models["url_ml_model"] = {
            "status": "completed",
            "phishing_probability": url_pred["phishing_probability"],
            "legitimate_probability": url_pred["legitimate_probability"],
            "risk_points": url_risk_result["risk_points"],
        }
        attributions.extend(url_pred["attributions"])
        reasons.extend(url_risk_result["reasons"])
        stages.append({"stage": "Ensemble classification", "status": "completed", "duration_ms": round((time.perf_counter() - t4) * 1000, 2), "detail": f"URL model p={url_pred['phishing_probability']:.2f}, risk_points={url_risk_result['risk_points']}."})
    elif is_loopback:
        individual_models["url_ml_model"] = {"status": "completed", "phishing_probability": 0.0, "legitimate_probability": 1.0, "risk_points": 0}
        reasons.append("Loopback development destinations are allowed locally.")
        stages.append({"stage": "Ensemble classification", "status": "completed", "duration_ms": 0.0, "detail": "Loopback allowed locally."})
    else:
        individual_models["url_ml_model"] = {"status": "skipped"}
        stages.append({"stage": "Ensemble classification", "status": "completed" if (text_result or visual_result) else "skipped", "duration_ms": round((time.perf_counter() - t4) * 1000, 2), "detail": "Combined non-URL evidence."})

    # 6. Final Calibrated 0-100 Risk Assessment (prevents double-counting)
    t5 = time.perf_counter()
    if is_loopback:
        composite_score = 0.0
        risk_level = "LOW"
        classification = "Safe"
        allowed = True
        confidence = 0.95
    else:
        url_component = 0.0
        if url_risk_result is not None and url_pred is not None:
            # Combine ML probability and heuristic points monotonically into 0-100
            pts_norm = min(1.0, url_risk_result["risk_points"] / 9.0)
            url_component = (0.55 * url_pred["phishing_probability"] + 0.45 * pts_norm) * 100.0

        text_component = 0.0
        if text_result is not None:
            text_component = text_result["phishing_probability"] * 70.0
            if text_result["sensitive_credential_lure"]:
                text_component += 18.0
            if text_result["urgency_detected"]:
                text_component += 10.0
            text_component = min(100.0, text_component)

        visual_component = 0.0
        if visual_result is not None:
            # Visual similarity alone cannot exceed 35 without URL or text corroboration
            corroborated = url_component >= 35.0 or text_component >= 35.0
            visual_component = visual_result["visual_risk_score"] if corroborated else min(visual_result["visual_risk_score"], 32.0)

        components = sorted([c for c in (url_component, text_component, visual_component) if c > 0], reverse=True)
        if not components and url_risk_result is None and text_result is None and visual_result is None:
            composite_score = 0.0
            risk_level = "UNKNOWN"
            classification = "Unknown"
            allowed = True
            confidence = 0.0
        else:
            # Avoid double-counting correlated phishing channels
            composite_score = components[0] + sum(c * 0.25 for c in components[1:])
            # Keep consistency with backend HIGH block decision if URL risk points >= 6
            if url_risk_result and url_risk_result["risk_level"] == "HIGH":
                composite_score = max(composite_score, 72.0)
            elif url_risk_result and url_risk_result["risk_level"] == "MEDIUM":
                composite_score = max(composite_score, 40.0)
            composite_score = round(min(100.0, composite_score), 1)

            if composite_score >= 70.0:
                risk_level = "HIGH"
                classification = "Phishing"
                allowed = False
            elif composite_score >= 35.0:
                risk_level = "MEDIUM"
                classification = "Suspicious"
                allowed = True
            else:
                risk_level = "LOW"
                classification = "Safe"
                allowed = True

            # Model confidence reflects model certainty & evidence coverage (separate from risk_score!)
            conf_parts = []
            if url_pred is not None:
                p = url_pred["phishing_probability"]
                conf_parts.append(max(0.55, abs(p - 0.5) * 2.0))
            if text_result is not None:
                p = text_result["phishing_probability"]
                conf_parts.append(max(0.55, abs(p - 0.5) * 2.0))
            if visual_result is not None:
                conf_parts.append(visual_result["confidence"])
            if domain_intel and domain_intel.get("registration_available"):
                conf_parts.append(0.90)
            confidence = round(min(0.98, sum(conf_parts) / max(1, len(conf_parts))), 3)

    stages.append({
        "stage": "Final risk assessment",
        "status": "completed",
        "duration_ms": round((time.perf_counter() - t5) * 1000, 2),
        "detail": f"{classification} ({risk_level}, score={composite_score}/100, confidence={confidence:.2f}).",
    })

    attributions.sort(key=lambda item: abs(item["contribution"]), reverse=True)
    unique_reasons = list(dict.fromkeys(reasons))

    return {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "target_url": safe_url,
        "classification": classification,
        "risk_score": composite_score,
        "risk_level": risk_level,
        "model_confidence": confidence,
        "allowed": allowed,
        "phishing_probability": url_pred["phishing_probability"] if url_pred else (text_result["phishing_probability"] if text_result else 0.0),
        "legitimate_probability": url_pred["legitimate_probability"] if url_pred else round(1.0 - (text_result["phishing_probability"] if text_result else 0.0), 4),
        "risk_points": url_risk_result["risk_points"] if url_risk_result else int(round(composite_score / 12.0)),
        "reasons": unique_reasons or ["No suspicious indicators detected across submitted evidence."],
        "individual_models": individual_models,
        "domain_intelligence": domain_intel,
        "features": url_pred["features"] if url_pred else {},
        "feature_attributions": attributions[:10],
        "pipeline_stages": stages,
        "search_context": search_context,
    }
