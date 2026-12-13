import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { AlertCircle, ArrowRight, CheckCircle2, Clock3, FileText, Image as ImageIcon, Loader2, Search, ShieldCheck, XCircle } from 'lucide-react';
import ScanResult from './ScanResult';
import {
  analyzeComplete,
  getWorkspaceActivity,
  sanitizeInputUrl,
  type CompleteScanResult,
  type PipelineStage,
} from '../services/platformApi';

type InputMode = 'url' | 'text' | 'screenshot';

const PIPELINE_STEPS_TEMPLATE: PipelineStage[] = [
  { stage: 'URL preprocessing', status: 'pending', duration_ms: 0, detail: 'Waiting' },
  { stage: 'NLP/Transformer analysis', status: 'pending', duration_ms: 0, detail: 'Waiting' },
  { stage: 'Visual screenshot analysis', status: 'pending', duration_ms: 0, detail: 'Waiting' },
  { stage: 'Domain reputation analysis', status: 'pending', duration_ms: 0, detail: 'Waiting' },
  { stage: 'Ensemble classification', status: 'pending', duration_ms: 0, detail: 'Waiting' },
  { stage: 'Final risk assessment', status: 'pending', duration_ms: 0, detail: 'Waiting' },
];

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Could not read the selected image file.'));
    reader.readAsDataURL(file);
  });
}

export default function Scanner({ onOpenReport }: { onOpenReport?: (scan: CompleteScanResult) => void }) {
  const [mode, setMode] = useState<InputMode>('url');
  const [targetUrl, setTargetUrl] = useState('');
  const [suspiciousText, setSuspiciousText] = useState('');
  const [imageBase64, setImageBase64] = useState('');
  const [imageName, setImageName] = useState('');
  const [ocrOverride, setOcrOverride] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<CompleteScanResult | null>(null);
  const [stages, setStages] = useState<PipelineStage[]>(PIPELINE_STEPS_TEMPLATE);
  const [recentScans, setRecentScans] = useState<CompleteScanResult[]>([]);

  function refreshHistory() {
    getWorkspaceActivity({ page: 1, page_size: 5 })
      .then(data => setRecentScans(data.items))
      .catch(() => { /* optional */ });
  }

  useEffect(() => {
    refreshHistory();
  }, []);

  async function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setError('Screenshot must be at most 5 MB.');
      return;
    }
    setError('');
    setImageName(file.name);
    setImageBase64(await fileToBase64(file));
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    setResult(null);

    const payload: { url?: string; suspicious_text?: string; image_base64?: string; ocr_text_override?: string } = {};
    try {
      if (targetUrl.trim()) payload.url = sanitizeInputUrl(targetUrl.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Enter a valid URL.');
      return;
    }
    if (suspiciousText.trim()) payload.suspicious_text = suspiciousText.trim();
    if (imageBase64) {
      payload.image_base64 = imageBase64;
      if (ocrOverride.trim()) payload.ocr_text_override = ocrOverride.trim();
    }

    if (!payload.url && !payload.suspicious_text && !payload.image_base64) {
      setError('Enter a URL, suspicious text, or website screenshot to analyze.');
      return;
    }

    setLoading(true);
    setStages(PIPELINE_STEPS_TEMPLATE.map(s => ({ ...s, status: 'running', detail: 'Processing…' })));

    try {
      const res = await analyzeComplete(payload);
      setResult(res);
      setStages(res.pipeline_stages);
      window.dispatchEvent(new Event('security-activity-updated'));
      refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis service failed.');
      setStages(PIPELINE_STEPS_TEMPLATE.map(s => ({ ...s, status: 'failed', detail: 'Aborted' })));
    } finally {
      setLoading(false);
    }
  }

  function resetForm() {
    setResult(null);
    setTargetUrl('');
    setSuspiciousText('');
    setImageBase64('');
    setImageName('');
    setOcrOverride('');
    setError('');
    setStages(PIPELINE_STEPS_TEMPLATE);
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">AI DETECTION &amp; EXPLAINABILITY</div>
          <h1>URL &amp; Threat Analysis</h1>
          <p>Inspect URLs, suspicious text messages, and website screenshots through the calibrated ensemble and Explainable AI pipeline.</p>
        </div>
      </div>

      <div className="panel scan-panel">
        <div className="mode-tabs" role="tablist" aria-label="Analysis input mode">
          <button type="button" role="tab" aria-selected={mode === 'url'} className={`mode-tab ${mode === 'url' ? 'active' : ''}`} onClick={() => setMode('url')}>
            <Search size={15} /> URL Analysis
          </button>
          <button type="button" role="tab" aria-selected={mode === 'text'} className={`mode-tab ${mode === 'text' ? 'active' : ''}`} onClick={() => setMode('text')}>
            <FileText size={15} /> Suspicious Text
          </button>
          <button type="button" role="tab" aria-selected={mode === 'screenshot'} className={`mode-tab ${mode === 'screenshot' ? 'active' : ''}`} onClick={() => setMode('screenshot')}>
            <ImageIcon size={15} /> Website Screenshot
          </button>
        </div>

        <form onSubmit={submit}>
          {mode === 'url' && (
            <>
              <label htmlFor="scan-url">Website URL</label>
              <div className="input-row">
                <input
                  id="scan-url"
                  type="text"
                  inputMode="url"
                  autoComplete="url"
                  placeholder="https://example.com"
                  value={targetUrl}
                  onChange={e => setTargetUrl(e.target.value)}
                  disabled={loading}
                />
                <button className="button primary" type="submit" disabled={loading}>
                  {loading ? <Loader2 className="spin" size={16} /> : <Search size={16} />}
                  <span>{loading ? 'Analyzing…' : 'Analyze'}</span>
                </button>
              </div>
              <p className="field-note">URLs are sanitized before transmission and never opened automatically by the backend.</p>
            </>
          )}

          {mode === 'text' && (
            <>
              <label htmlFor="scan-text">Suspicious Email, SMS, or Page Text</label>
              <textarea
                id="scan-text"
                rows={4}
                placeholder="Paste suspicious login alert, OTP lure, or webpage wording…"
                value={suspiciousText}
                onChange={e => setSuspiciousText(e.target.value)}
                disabled={loading}
              />
              <div className="mm-actions">
                <button className="button primary" type="submit" disabled={loading}>
                  {loading ? <Loader2 className="spin" size={16} /> : <FileText size={16} />}
                  <span>{loading ? 'Analyzing…' : 'Analyze Text'}</span>
                </button>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setSuspiciousText('Urgent security alert: your PayPal account is suspended. Verify your password and OTP immediately at https://paypal-verify-check.example/login')}
                >
                  Load suspicious text example
                </button>
              </div>
            </>
          )}

          {mode === 'screenshot' && (
            <>
              <label htmlFor="scan-image">Website Screenshot (PNG, JPEG, or WebP · max 5 MB)</label>
              <div className="screenshot-upload-box">
                <input id="scan-image" type="file" accept="image/png,image/jpeg,image/webp" onChange={handleFileChange} disabled={loading} />
                {imageName && <span className="muted">Attached: {imageName}</span>}
              </div>
              <label htmlFor="scan-ocr" style={{ marginTop: 12 }}>Claimed URL &amp; Optional OCR Transcript</label>
              <div className="input-row">
                <input
                  id="scan-url-ref"
                  type="text"
                  placeholder="Optional claimed URL (for brand-domain correlation)"
                  value={targetUrl}
                  onChange={e => setTargetUrl(e.target.value)}
                  disabled={loading}
                />
                <input
                  id="scan-ocr"
                  type="text"
                  placeholder="Optional visible text transcript if host lacks Tesseract"
                  value={ocrOverride}
                  onChange={e => setOcrOverride(e.target.value)}
                  disabled={loading}
                />
                <button className="button primary" type="submit" disabled={loading || !imageBase64}>
                  {loading ? <Loader2 className="spin" size={16} /> : <ImageIcon size={16} />}
                  <span>Analyze Screenshot</span>
                </button>
              </div>
              <p className="field-note">Visual layout similarity alone is supporting evidence only and never proof of fraud without URL or content corroboration.</p>
            </>
          )}
        </form>
      </div>

      {(loading || result) && (
        <section className="panel pipeline-panel" aria-label="AI analysis pipeline">
          <div className="panel-heading">
            <div><h3>AI Analysis Pipeline</h3><p>Actual backend stage execution status and latency</p></div>
          </div>
          <div className="pipeline-grid">
            {stages.map(s => (
              <div key={s.stage} className={`pipeline-step status-${s.status}`}>
                <div className="pipeline-step-head">
                  {s.status === 'running' ? <Loader2 className="spin" size={14} /> : s.status === 'completed' ? <CheckCircle2 size={14} /> : s.status === 'failed' ? <XCircle size={14} /> : <Clock3 size={14} />}
                  <strong>{s.stage}</strong>
                </div>
                <span className="pipeline-meta">{s.status.toUpperCase()} {s.duration_ms > 0 ? `· ${s.duration_ms} ms` : ''}</span>
                <p>{s.detail}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {error && <div className="notice error" role="alert"><AlertCircle size={18} /><span>{error}</span></div>}

      {result && (
        <ScanResult
          result={result}
          target={result.target_url || result.hostname || 'Text / Screenshot payload'}
          onNewScan={resetForm}
          onOpenFullReport={onOpenReport ? () => onOpenReport(result) : undefined}
        />
      )}

      {!result && !loading && !error && (
        <div className="empty-state">
          <span className="empty-icon"><ShieldCheck size={23} /></span>
          <h2>Ready to inspect URLs, text, and screenshots</h2>
          <p>Results include a calibrated 0–100 risk score, separate model confidence, domain registration intelligence, and feature attributions.</p>
          <button
            className="text-button"
            type="button"
            onClick={() => {
              setMode('url');
              setTargetUrl('https://example.com');
            }}
          >
            Use verified benign example (example.com) <ArrowRight size={15} />
          </button>
        </div>
      )}

      {recentScans.length > 0 && (
        <section className="panel" style={{ marginTop: 18 }}>
          <div className="panel-heading">
            <div><h3>Recent Scan History</h3><p>Click any scan to open its complete report</p></div>
          </div>
          <ul className="security-event-list">
            {recentScans.map(s => (
              <li key={s.scan_id} className="security-event-row">
                <span className="event-kind"><Clock3 size={15} /></span>
                <div className="security-event-main">
                  <strong>{s.hostname || 'submission'}</strong>
                  <span>{s.classification} · Score {s.risk_score}/100 · Conf {(s.model_confidence * 100).toFixed(0)}%</span>
                </div>
                <span className={`risk-pill risk-${s.risk_level.toLowerCase()}`}>{s.risk_level}</span>
                {onOpenReport && (
                  <button type="button" className="text-button inline-btn" onClick={() => onOpenReport(s)}>
                    View report
                  </button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </section>
  );
}
