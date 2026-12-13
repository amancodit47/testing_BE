import { AlertTriangle, CheckCircle2, Download, Eye, HelpCircle, RotateCcw, ShieldAlert } from 'lucide-react';
import type { CompleteScanResult } from '../services/platformApi';
import { downloadScanReport } from './ScanReportModal';

export default function ScanResult({
  result,
  target,
  onNewScan,
  onOpenFullReport,
}: {
  result: CompleteScanResult;
  target: string;
  onNewScan: () => void;
  onOpenFullReport?: () => void;
}) {
  const level = result.risk_level.toLowerCase();
  const Icon = level === 'high' ? ShieldAlert : level === 'medium' ? AlertTriangle : level === 'low' ? CheckCircle2 : HelpCircle;
  const mlPct = Math.round(result.phishing_probability * 100);
  const confPct = Math.round(result.model_confidence * 100);
  const features = Object.entries(result.features || {});
  const maxAbsAttr = Math.max(0.1, ...(result.feature_attributions || []).map(a => Math.abs(a.contribution)));

  return (
    <div className="result-stack">
      <article className={`result-banner risk-${level}`}>
        <span className="result-icon"><Icon size={23} /></span>
        <div className="result-copy">
          <span className="eyebrow">SCAN ID · {result.scan_id} · {new Date(result.timestamp).toLocaleString()}</span>
          <h2>{result.classification} ({result.risk_level} Risk)</h2>
          <p>{target}</p>
        </div>
        <div className="result-stat">
          <strong>{result.risk_score}/100</strong>
          <span>Confidence: {confPct}%</span>
        </div>
      </article>

      <div className="result-grid">
        <section className="panel">
          <div className="panel-heading"><div><h3>Detection evidence</h3><p>Verified signals from backend risk engine</p></div></div>
          {result.reasons.length ? (
            <ul className="reason-list">
              {result.reasons.map((reason, i) => <li key={`${i}-${reason}`}><span className="reason-dot" /><span>{reason}</span></li>)}
            </ul>
          ) : (
            <p className="muted">No risk reasons were returned.</p>
          )}
        </section>

        <section className="panel">
          <div className="panel-heading"><div><h3>Ensemble &amp; Confidence</h3><p>Risk score and model certainty are tracked independently</p></div></div>
          <div className="probability"><span>Composite Risk Score</span><strong>{result.risk_score} / 100</strong></div>
          <div className="meter"><span style={{ width: `${Math.max(0, Math.min(result.risk_score, 100))}%` }} /></div>
          <div className="detail-row"><span>Model Confidence</span><strong>{confPct}%</strong></div>
          <div className="detail-row"><span>Phishing ML Probability</span><strong>{mlPct}%</strong></div>
          <div className="detail-row"><span>Legitimate Probability</span><strong>{(result.legitimate_probability * 100).toFixed(1)}%</strong></div>
          <div className="detail-row"><span>Policy Decision</span><strong>{result.allowed ? 'Allowed' : 'Blocked by policy'}</strong></div>
        </section>
      </div>

      {result.feature_attributions?.length > 0 && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Explainable AI — Logit Feature Attributions</h3>
              <p>Actual standardized model contributions pushing score toward Phishing (+) or Safe (−)</p>
            </div>
          </div>
          <div className="attr-list">
            {result.feature_attributions.map((attr, idx) => {
              const widthPct = Math.min(100, Math.round((Math.abs(attr.contribution) / maxAbsAttr) * 100));
              return (
                <div key={idx} className="attr-visual-row">
                  <div className="attr-label">
                    <strong>{attr.feature}</strong>
                    <span>val: {attr.value}</span>
                  </div>
                  <div className="attr-bar-track">
                    <div
                      className={`attr-bar-fill ${attr.contribution >= 0 ? 'pos' : 'neg'}`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                  <strong className={attr.contribution >= 0 ? 'attr-pos' : 'attr-neg'}>
                    {attr.contribution >= 0 ? '+' : ''}{attr.contribution}
                  </strong>
                </div>
              );
            })}
          </div>
        </section>
      )}

      <section className="panel">
        <div className="panel-heading">
          <div><h3>Domain intelligence</h3><p>Registration data returned by RDAP lookup</p></div>
          <span className={`status-chip ${result.domain_intelligence.registration_available ? 'status-ok' : 'status-muted'}`}>
            {result.domain_intelligence.registration_available ? 'Available' : 'Unknown'}
          </span>
        </div>
        <div className="details-grid">
          <div><span>Domain</span><strong>{result.domain_intelligence.domain || 'Unknown'}</strong></div>
          <div><span>Domain age</span><strong>{result.domain_intelligence.domain_age_days == null ? 'Unknown' : `${result.domain_intelligence.domain_age_days} days`}</strong></div>
          <div><span>Registration risk</span><strong>{result.domain_intelligence.domain_age_risk || 'UNKNOWN'}</strong></div>
        </div>
        {result.domain_intelligence.lookup_error && <p className="field-note">{result.domain_intelligence.lookup_error}</p>}
      </section>

      {features.length > 0 && (
        <details className="panel feature-details">
          <summary>Raw URL feature vector <span>{features.length} features</span></summary>
          <div className="feature-grid">
            {features.map(([key, value]) => <div className="detail-row" key={key}><span>{key}</span><strong>{value}</strong></div>)}
          </div>
        </details>
      )}

      <div className="mm-actions">
        {onOpenFullReport && (
          <button type="button" className="button primary" onClick={onOpenFullReport}>
            <Eye size={15} /> View Full Report
          </button>
        )}
        <button type="button" className="button secondary" onClick={() => downloadScanReport(result, 'md')}>
          <Download size={15} /> Download Report
        </button>
        <button type="button" className="button secondary" onClick={onNewScan}>
          <RotateCcw size={15} /> Scan Another URL
        </button>
      </div>
    </div>
  );
}
