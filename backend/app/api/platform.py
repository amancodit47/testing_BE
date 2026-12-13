"""Complete Platform API routes: multimodal analysis, workspace overview/activity/cache, heartbeat, notifications, and model metrics."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from ml.inference.url_model import MODEL_PATH
from ml.text_model.text_classifier import suspicious_text_classifier
from app.services.ensemble_engine import evaluate_complete_analysis
from app.services.workspace_store import workspace_store

router = APIRouter(prefix="/api/v1", tags=["Platform"])


class CompleteAnalysisRequest(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    suspicious_text: str | None = Field(default=None, max_length=30000)
    image_base64: str | None = Field(default=None, max_length=8_000_000)
    ocr_text_override: str | None = Field(default=None, max_length=5000)
    source: Literal["dashboard", "extension"] = "dashboard"


class HeartbeatRequest(BaseModel):
    extension_version: str = Field(default="2.1.0", max_length=32)
    browser_info: str = Field(default="Chrome", max_length=120)
    protection_enabled: bool = True
    auto_scan: bool = True
    policy_mode: str = Field(default="strict_block", max_length=32)
    active_rules_count: int = Field(default=0, ge=0, le=10000)
    last_sync: str | None = Field(default=None, max_length=64)


class WorkspaceCacheSyncRequest(BaseModel):
    entries: list[dict[str, Any]] = Field(max_length=500)


@router.post("/analyze/complete")
def analyze_complete_endpoint(payload: CompleteAnalysisRequest):
    if not any([
        payload.url and payload.url.strip(),
        payload.suspicious_text and payload.suspicious_text.strip(),
        payload.image_base64 and payload.image_base64.strip(),
    ]):
        raise HTTPException(
            status_code=422,
            detail="Provide a URL, suspicious text, or website screenshot to analyze.",
        )
    try:
        result = evaluate_complete_analysis(
            url=payload.url,
            suspicious_text=payload.suspicious_text,
            image_base64=payload.image_base64,
            ocr_text_override=payload.ocr_text_override,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    workspace_store.record_scan(result, source=payload.source)
    return result


@router.get("/workspace/overview")
def workspace_overview_endpoint():
    return workspace_store.get_overview()


@router.get("/workspace/activity")
def workspace_activity_endpoint(
    days: int | None = Query(default=None, ge=1, le=365),
    start: str | None = None,
    end: str | None = None,
    event_type: str = "",
    risk_level: str = "",
    classification: str = "",
    domain: str = "",
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=20, ge=1, le=100),
):
    return workspace_store.list_activity(
        start=start,
        end=end,
        days=days,
        event_type=event_type,
        risk_level=risk_level,
        classification=classification,
        domain=domain,
        page=page,
        page_size=page_size,
    )


@router.get("/workspace/activity/export")
def workspace_activity_export_endpoint(
    days: int | None = Query(default=None, ge=1, le=365),
    start: str | None = None,
    end: str | None = None,
    event_type: str = "",
    risk_level: str = "",
    classification: str = "",
    domain: str = "",
):
    csv_text = workspace_store.export_activity_csv(
        start=start,
        end=end,
        days=days,
        event_type=event_type,
        risk_level=risk_level,
        classification=classification,
        domain=domain,
    )
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="spot-the-fake-activity.csv"'},
    )


@router.get("/workspace/scans/{scan_id}")
def workspace_scan_detail_endpoint(scan_id: str):
    scan = workspace_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    return scan


@router.get("/workspace/threat-cache")
def workspace_threat_cache_list_endpoint(
    search: str = "",
    risk_level: str = "",
    category: str = "",
    status: str = "",
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=20, ge=1, le=100),
):
    return workspace_store.list_threat_cache(
        search=search,
        risk_level=risk_level,
        category=category,
        status=status,
        page=page,
        page_size=page_size,
    )


@router.post("/workspace/threat-cache/sync")
def workspace_threat_cache_sync_endpoint(payload: WorkspaceCacheSyncRequest):
    return workspace_store.sync_threat_cache(payload.entries, source="extension")


@router.delete("/workspace/threat-cache/{cache_id}")
def workspace_threat_cache_delete_endpoint(cache_id: str):
    return {"deleted": workspace_store.delete_threat_cache_entry(cache_id)}


@router.delete("/workspace/threat-cache")
def workspace_threat_cache_clear_endpoint():
    return {"deleted": workspace_store.clear_threat_cache()}


@router.post("/extension/heartbeat")
def extension_heartbeat_endpoint(payload: HeartbeatRequest, request: Request):
    ua = request.headers.get("user-agent") or payload.browser_info
    data = payload.model_dump()
    if payload.browser_info == "Chrome" and ua:
        data["browser_info"] = ua[:120]
    return workspace_store.record_extension_heartbeat(data)


@router.get("/extension/status")
def extension_status_endpoint():
    return workspace_store.get_extension_status()


@router.get("/notifications")
def list_notifications_endpoint(limit: int = Query(default=40, ge=1, le=100)):
    return workspace_store.list_notifications(limit=limit)


@router.patch("/notifications/{notification_id}/read")
def mark_notification_read_endpoint(notification_id: str):
    return {"updated": workspace_store.mark_notification_read(notification_id)}


@router.post("/notifications/read-all")
def mark_all_notifications_read_endpoint():
    return {"updated": workspace_store.mark_all_notifications_read()}


@router.get("/models/performance")
def models_performance_endpoint():
    metadata_path = MODEL_PATH.with_name("metadata.json")
    url_meta = {}
    if metadata_path.is_file():
        try:
            url_meta = json.loads(metadata_path.read_text(encoding="utf-8"))
        except Exception:
            url_meta = {}

    metrics = url_meta.get("metrics", {})
    tp = int(metrics.get("tp", 0))
    tn = int(metrics.get("tn", 0))
    fp = int(metrics.get("fp", 0))
    fn = int(metrics.get("fn", 0))
    url_fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    url_perf = {
        "model_name": url_meta.get("model_type", "NumPy Logistic Regression (URL)"),
        "dataset": f"{url_meta.get('dataset', 'PhiUSIIL')} (UCI #{url_meta.get('uci_dataset_id', 967)})",
        "samples_total": tp + tn + fp + fn,
        "accuracy": round(float(metrics.get("accuracy", 0.0)), 4),
        "precision": round(float(metrics.get("precision", 0.0)), 4),
        "recall": round(float(metrics.get("recall", 0.0)), 4),
        "f1": round(float(metrics.get("f1", 0.0)), 4),
        "roc_auc": round(float(metrics.get("roc_auc", 0.0)), 4),
        "fpr": url_fpr,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "evaluation_date": "Bundled artifact (metadata.json)",
        "note": "Offline 20% test-set split metrics from training artifact; does not measure live production traffic.",
    }
    text_perf = suspicious_text_classifier.evaluate_holdout()
    live_overview = workspace_store.get_overview()

    return {
        "models": [url_perf, text_perf],
        "live_detection_stats": live_overview["stats"],
        "disclaimer": "Offline benchmark metrics are measured on held-out test datasets and are distinct from live scan counts.",
    }
