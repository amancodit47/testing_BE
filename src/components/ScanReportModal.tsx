import { Download, ShieldAlert, ShieldCheck, AlertTriangle, X } from 'lucide-react';
import type { CompleteScanResult } from '../services/platformApi';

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

export default function ScanReportModal({ scan, onClose }: { scan: CompleteScanResult; onClose: () => void }) {
  const Icon = scan.risk_level === 'HIGH' ? ShieldAlert : scan.risk_level === 'MEDIUM' ? AlertTriangle : ShieldCheck;
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="report-modal-title">
      <div className="modal-card">
        <div className="modal-header">
          <div className="modal-title-group">
            <span className={`risk-pill risk-${scan.risk_level.toLowerCase()}`}>{scan.risk_level}</span>
            <h2 id="report-modal-title">Security Scan Report</h2>
          </div>
          <button type="button" className="icon-close" onClick={onClose} aria-label="Close report">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className={`result-banner risk-${scan.risk_level.toLowerCase()}`}>
            <span className="result-icon"><Icon size={21} /></span>
            <div className="result-copy">
              <span className="eyebrow">SCAN ID · {scan.scan_id}</span>
              <h3>{scan.classification} · Risk Score {scan.risk_score}/100</h3>
              <p>{scan.hostname || scan.target_url || 'Submitted text / screenshot'} · {new Date(scan.timestamp).toLocaleString()}</p>
            </div>
            <div className="result-stat">
              <strong>{(scan.model_confidence * 100).toFixed(0)}%</strong>
              <span>confidence</span>
            </div>
          </div>

          <div className="result-grid">
            <section className="panel">
              <h3>Detection Reasons</h3>
              <ul className="reason-list" style={{ marginTop: 10 }}>
                {scan.reasons.map((r, i) => <li key={i}><span className="reason-dot" /><span>{r}</span></li>)}
              </ul>
            </section>

            <section className="panel">
              <h3>Domain &amp; Model Details</h3>
              <div className="detail-row"><span>Domain</span><strong>{scan.domain_intelligence?.domain || 'Unknown'}</strong></div>
              <div className="detail-row"><span>Domain Age</span><strong>{scan.domain_intelligence?.domain_age_days != null ? `${scan.domain_intelligence.domain_age_days} days` : 'Unknown'}</strong></div>
              <div className="detail-row"><span>Registration Risk</span><strong>{scan.domain_intelligence?.domain_age_risk || 'UNKNOWN'}</strong></div>
              <div className="detail-row"><span>ML Probability</span><strong>{(scan.phishing_probability * 100).toFixed(1)}%</strong></div>
              <div className="detail-row"><span>Action Taken</span><strong>{scan.action_taken || (scan.allowed ? 'Allowed' : 'Blocked')}</strong></div>
            </section>
          </div>

          {scan.feature_attributions?.length > 0 && (
            <section className="panel">
              <h3>Explainable AI — Top Contributing Features</h3>
              <div className="attr-list">
                {scan.feature_attributions.slice(0, 8).map((attr, idx) => (
                  <div key={idx} className="attr-row">
                    <span>{attr.feature} <em>({attr.value})</em></span>
                    <strong className={attr.contribution >= 0 ? 'attr-pos' : 'attr-neg'}>
                      {attr.contribution >= 0 ? '+' : ''}{attr.contribution}
                    </strong>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>

        <div className="modal-footer">
          <button type="button" className="button secondary" onClick={() => downloadScanReport(scan, 'json')}>
            <Download size={15} /> Download JSON
          </button>
          <button type="button" className="button primary" onClick={() => downloadScanReport(scan, 'md')}>
            <Download size={15} /> Download Report (.md)
          </button>
        </div>
      </div>
    </div>
  );
}
