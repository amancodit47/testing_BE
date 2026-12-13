import { authApiUrl, bootstrapCsrf } from './authApi';
import { analyzeUrl } from './analysisApi';
import { sanitizeUrlForAnalysis } from '../../extension/url-privacy.mjs';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN';

export interface PipelineStage {
  stage: string;
  status: 'pending' | 'running' | 'completed' | 'skipped' | 'failed';
  duration_ms: number;
  detail: string;
}

export interface FeatureAttribution {
  feature: string;
  value: number;
  contribution: number;
  direction: 'increases_risk' | 'reduces_risk';
}

export interface CompleteScanResult {
  scan_id: string;
  timestamp: string;
  target_url: string | null;
  hostname?: string;
  classification: 'Safe' | 'Suspicious' | 'Phishing' | 'Unknown';
  risk_score: number;
  risk_level: RiskLevel;
  model_confidence: number;
  allowed: boolean;
  action_taken?: string;
  source?: string;
  phishing_probability: number;
  legitimate_probability: number;
  risk_points: number;
  reasons: string[];
  individual_models: Record<string, Record<string, unknown>>;
  domain_intelligence: {
    domain: string;
    registration_available: boolean;
    registration_date: string | null;
    domain_age_days: number | null;
    domain_age_risk: string;
    lookup_error: string | null;
  };
  features: Record<string, number>;
  feature_attributions: FeatureAttribution[];
  pipeline_stages: PipelineStage[];
}

export interface WorkspaceOverview {
  protection_status: {
    backend_online: boolean;
    extension_connected: boolean;
    protection_mode: string;
    overall_status: string;
    last_successful_scan: string | null;
    last_synchronization: string | null;
  };
  stats: {
    total_events: number;
    total_scans: number;
    confirmed_threats: number;
    warnings: number;
    allowed_urls: number;
    blocked_urls: number;
  };
  by_risk: Record<RiskLevel, number>;
  by_type: Record<string, number>;
  daily: Array<{ date: string; count: number; threats: number }>;
  recent_events: CompleteScanResult[];
}

export interface ActivityResponse {
  items: CompleteScanResult[];
  total: number;
  page: number;
  page_size: number;
  summary: {
    total_scans: number;
    confirmed_threats: number;
    warnings: number;
    allowed_urls: number;
    blocked_urls: number;
  };
  by_risk: Record<RiskLevel, number>;
  daily: Array<{ date: string; count: number }>;
}

export interface ThreatCacheItem {
  cache_id: string;
  hostname: string;
  category: 'phishing' | 'malware' | 'suspicious' | 'trusted';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH';
  source: string;
  first_detected: string;
  last_updated: string;
  expires_at: string;
  verification_status: 'confirmed' | 'unverified' | 'trusted';
  status: 'active' | 'expired';
  reasons: string[];
  risk_score: number;
}

export interface ThreatCacheResponse {
  items: ThreatCacheItem[];
  total: number;
  page: number;
  page_size: number;
  summary: {
    total: number;
    confirmed_malicious: number;
    suspicious: number;
    trusted: number;
    fresh: number;
    last_sync: string | null;
    freshness_percent: number;
  };
}

export interface ExtensionStatus {
  connected: boolean;
  extension_version: string | null;
  browser_info: string | null;
  protection_enabled: boolean;
  auto_scan: boolean;
  policy_mode: string;
  active_rules_count: number;
  last_heartbeat: string | null;
  last_sync: string | null;
}

export interface SecurityNotification {
  notification_id: string;
  type: string;
  title: string;
  message: string;
  severity: RiskLevel;
  read: boolean;
  scan_id: string | null;
  timestamp: string;
}

export interface ModelPerformanceItem {
  model_name: string;
  dataset: string;
  samples_total: number;
  test_samples?: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc?: number;
  fpr: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
  evaluation_date: string;
  note: string;
}

async function apiFetch<T>(path: string, options: { method?: string; body?: unknown; timeoutMs?: number } = {}): Promise<T> {
  const method = options.method || 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    try {
      const csrf = await bootstrapCsrf();
      if (csrf) headers['X-CSRF-Token'] = csrf;
    } catch { /* optional */ }
  }
  let res: Response;
  try {
    res = await fetch(authApiUrl(path), {
      method,
      credentials: 'include',
      headers,
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 15000),
    });
  } catch (err) {
    if (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new Error('Backend request timed out (server offline or waking up). Check backend connectivity and try again.');
    }
    throw err;
  }
  if (!res.ok) {
    let detail = `Backend returned HTTP ${res.status}.`;
    try {
      const err = await res.json();
      if (typeof err?.detail === 'string') detail = err.detail;
    } catch { /* ignore */ }
    if (res.status === 404 && (!detail || detail === 'Not Found')) {
      detail = 'Endpoint not found on the configured backend (404). Redeploy the updated backend from testing_BE or run uvicorn locally on port 8000.';
    }
    const apiErr = new Error(detail) as Error & { status?: number };
    apiErr.status = res.status;
    throw apiErr;
  }
  return res.json() as Promise<T>;
}

export function sanitizeInputUrl(raw: string): string {
  const trimmed = raw.trim();
  const normalized = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
  const parsed = new URL(normalized);
  if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
    throw new Error('Enter a valid HTTP or HTTPS URL without embedded credentials.');
  }
  return sanitizeUrlForAnalysis(parsed.toString()) || parsed.toString();
}

export async function analyzeComplete(payload: {
  url?: string;
  suspicious_text?: string;
  image_base64?: string;
  ocr_text_override?: string;
}): Promise<CompleteScanResult> {
  const cleanPayload = { ...payload };
  if (cleanPayload.url) {
    cleanPayload.url = sanitizeInputUrl(cleanPayload.url);
  }
  try {
    return await apiFetch<CompleteScanResult>('/v1/analyze/complete', {
      method: 'POST',
      body: cleanPayload,
      timeoutMs: 25000,
    });
  } catch (err) {
    const status = (err as Error & { status?: number })?.status;
    if (status === 404 && cleanPayload.url && !cleanPayload.suspicious_text && !cleanPayload.image_base64) {
      const pre = await analyzeUrl(cleanPayload.url);
      const hostname = pre.domain_intelligence?.domain || new URL(cleanPayload.url).hostname;
      const probPct = Math.round(pre.phishing_probability * 100);
      const riskScore = pre.risk_level === 'HIGH' ? Math.max(70, probPct) : pre.risk_level === 'MEDIUM' ? Math.max(40, Math.min(69, probPct)) : Math.min(39, probPct);
      return {
        scan_id: pre.scan_reference || `legacy-${Date.now()}`,
        timestamp: new Date().toISOString(),
        target_url: cleanPayload.url,
        hostname,
        classification: pre.risk_level === 'HIGH' ? 'Phishing' : pre.risk_level === 'MEDIUM' ? 'Suspicious' : pre.risk_level === 'LOW' ? 'Safe' : 'Unknown',
        risk_score: riskScore,
        risk_level: pre.risk_level,
        model_confidence: Math.max(pre.phishing_probability, pre.legitimate_probability),
        allowed: pre.allowed,
        action_taken: pre.allowed ? 'allowed' : 'blocked',
        source: 'legacy_precheck_fallback',
        phishing_probability: pre.phishing_probability,
        legitimate_probability: pre.legitimate_probability,
        risk_points: pre.risk_points,
        reasons: pre.reasons,
        individual_models: {
          url_model: {
            status: 'completed',
            phishing_probability: pre.phishing_probability,
            legitimate_probability: pre.legitimate_probability,
          },
        },
        domain_intelligence: pre.domain_intelligence,
        features: pre.features,
        feature_attributions: [],
        pipeline_stages: [
          { stage: 'URL preprocessing', status: 'completed', duration_ms: 1, detail: `Normalized ${hostname}` },
          { stage: 'Domain reputation analysis', status: 'completed', duration_ms: 0, detail: `Age risk: ${pre.domain_intelligence?.domain_age_risk || 'UNKNOWN'}` },
          { stage: 'Final risk assessment', status: 'completed', duration_ms: 0, detail: 'Served via /api/v1/precheck fallback.' },
        ],
      };
    }
    throw err;
  }
}

export function getWorkspaceOverview(): Promise<WorkspaceOverview> {
  return apiFetch('/v1/workspace/overview', { timeoutMs: 8000 });
}

export function getWorkspaceActivity(params: {
  days?: number;
  start?: string;
  end?: string;
  event_type?: string;
  risk_level?: string;
  classification?: string;
  domain?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ActivityResponse> {
  const qs = new URLSearchParams();
  if (params.days) qs.set('days', String(params.days));
  if (params.start) qs.set('start', params.start);
  if (params.end) qs.set('end', params.end);
  if (params.event_type) qs.set('event_type', params.event_type);
  if (params.risk_level) qs.set('risk_level', params.risk_level);
  if (params.classification) qs.set('classification', params.classification);
  if (params.domain) qs.set('domain', params.domain);
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 15));
  return apiFetch(`/v1/workspace/activity?${qs}`);
}

export function activityExportUrl(params: {
  days?: number;
  start?: string;
  end?: string;
  event_type?: string;
  risk_level?: string;
  classification?: string;
  domain?: string;
}): string {
  const qs = new URLSearchParams();
  if (params.days) qs.set('days', String(params.days));
  if (params.start) qs.set('start', params.start);
  if (params.end) qs.set('end', params.end);
  if (params.event_type) qs.set('event_type', params.event_type);
  if (params.risk_level) qs.set('risk_level', params.risk_level);
  if (params.classification) qs.set('classification', params.classification);
  if (params.domain) qs.set('domain', params.domain);
  return authApiUrl(`/v1/workspace/activity/export?${qs}`);
}

export function getScanDetail(scanId: string): Promise<CompleteScanResult> {
  return apiFetch(`/v1/workspace/scans/${encodeURIComponent(scanId)}`);
}

export function getWorkspaceThreatCache(params: {
  search?: string;
  risk_level?: string;
  category?: string;
  status?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ThreatCacheResponse> {
  const qs = new URLSearchParams();
  if (params.search) qs.set('search', params.search);
  if (params.risk_level) qs.set('risk_level', params.risk_level);
  if (params.category) qs.set('category', params.category);
  if (params.status) qs.set('status', params.status);
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 15));
  return apiFetch(`/v1/workspace/threat-cache?${qs}`);
}

export function deleteWorkspaceThreatEntry(cacheId: string): Promise<{ deleted: boolean }> {
  return apiFetch(`/v1/workspace/threat-cache/${encodeURIComponent(cacheId)}`, { method: 'DELETE' });
}

export function clearWorkspaceThreatCache(): Promise<{ deleted: number }> {
  return apiFetch('/v1/workspace/threat-cache', { method: 'DELETE' });
}

export function getExtensionStatus(): Promise<ExtensionStatus> {
  return apiFetch('/v1/extension/status', { timeoutMs: 5000 });
}

export function getNotifications(): Promise<{ items: SecurityNotification[]; unread_count: number; total: number }> {
  return apiFetch('/v1/notifications', { timeoutMs: 5000 });
}

export function markNotificationRead(id: string): Promise<{ updated: boolean }> {
  return apiFetch(`/v1/notifications/${encodeURIComponent(id)}/read`, { method: 'PATCH' });
}

export function markAllNotificationsRead(): Promise<{ updated: number }> {
  return apiFetch('/v1/notifications/read-all', { method: 'POST' });
}

export function getModelsPerformance(): Promise<{
  models: ModelPerformanceItem[];
  live_detection_stats: WorkspaceOverview['stats'];
  disclaimer: string;
}> {
  return apiFetch('/v1/models/performance');
}

export function downloadScanReport(scan: CompleteScanResult, format: 'json' | 'md' = 'md') {
  const filenameBase = `${scan.scan_id || 'spot-the-fake-report'}`;
  if (format === 'json') {
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${filenameBase}.json`;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }

  const reasonsMd = scan.reasons.map(r => `- ${r}`).join('\n') || '- None';
  const attrsMd = (scan.feature_attributions || [])
    .map(a => `- \`${a.feature}\` (value=${a.value}): ${a.contribution >= 0 ? '+' : ''}${a.contribution} (${a.direction})`)
    .join('\n') || '- Not applicable';

  const md = [
    `# Spot the Fake — Security Scan Report`,
    ``,
    `- **Scan ID:** \`${scan.scan_id}\``,
    `- **Timestamp:** ${scan.timestamp}`,
    `- **Target / Hostname:** ${scan.hostname || scan.target_url || 'Text/Screenshot submission'}`,
    `- **Classification:** **${scan.classification}**`,
    `- **Risk Score:** **${scan.risk_score} / 100** (${scan.risk_level})`,
    `- **Model Confidence:** ${(scan.model_confidence * 100).toFixed(1)}%`,
    `- **Policy Decision:** ${scan.allowed ? 'Allowed' : 'Blocked'}`,
    ``,
    `## Detection Reasons`,
    reasonsMd,
    ``,
    `## Domain Intelligence`,
    `- **Domain:** ${scan.domain_intelligence?.domain || 'Unknown'}`,
    `- **Domain Age:** ${scan.domain_intelligence?.domain_age_days != null ? `${scan.domain_intelligence.domain_age_days} days` : 'Unknown'}`,
    `- **Registration Risk:** ${scan.domain_intelligence?.domain_age_risk || 'UNKNOWN'}`,
    ``,
    `## Explainable AI Feature Attributions`,
    attrsMd,
  ].join('\n');

  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${filenameBase}.md`;
  a.click();
  URL.revokeObjectURL(url);
}
