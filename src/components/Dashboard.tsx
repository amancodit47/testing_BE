import { useCallback, useEffect, useState } from 'react';
import {
  Activity as ActivityIcon,
  AlertCircle,
  ArrowRight,
  Brain,
  CheckCircle2,
  Clock3,
  Eye,
  Loader2,
  Puzzle,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { Page } from '../App';
import { checkBackend } from '../services/analysisApi';
import {
  getModelsPerformance,
  getWorkspaceOverview,
  type CompleteScanResult,
  type ModelPerformanceItem,
  type WorkspaceOverview,
} from '../services/platformApi';

function formatTime(value: string | null | undefined) {
  if (!value) return 'None recorded';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function RiskDonut({ byRisk }: { byRisk: Record<string, number> }) {
  const low = byRisk.LOW ?? 0;
  const medium = byRisk.MEDIUM ?? 0;
  const high = byRisk.HIGH ?? 0;
  const unknown = byRisk.UNKNOWN ?? 0;
  const total = low + medium + high + unknown;

  if (total === 0) {
    return <p className="muted">No scans recorded yet. Run a URL analysis to populate risk distribution.</p>;
  }

  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const segments = [
    { label: 'Low', count: low, color: '#238259' },
    { label: 'Medium', count: medium, color: '#c48718' },
    { label: 'High', count: high, color: '#c23e3e' },
    { label: 'Unknown', count: unknown, color: '#718096' },
  ];

  let offset = 0;
  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 120 120" className="donut-svg" role="img" aria-label="Risk distribution donut chart">
        <circle cx="60" cy="60" r={radius} fill="none" stroke="#e9eef5" strokeWidth="14" />
        {segments.map(seg => {
          if (seg.count <= 0) return null;
          const dash = (seg.count / total) * circumference;
          const el = (
            <circle
              key={seg.label}
              cx="60"
              cy="60"
              r={radius}
              fill="none"
              stroke={seg.color}
              strokeWidth="14"
              strokeDasharray={`${dash} ${circumference - dash}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 60 60)"
            />
          );
          offset += dash;
          return el;
        })}
        <text x="60" y="57" textAnchor="middle" className="donut-total">{total}</text>
        <text x="60" y="72" textAnchor="middle" className="donut-sub">SCANS</text>
      </svg>
      <ul className="donut-legend">
        {segments.map(seg => (
          <li key={seg.label}>
            <span className="legend-dot" style={{ background: seg.color }} />
            <span>{seg.label}</span>
            <strong>{seg.count}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

function DailyBarChart({ daily }: { daily: Array<{ date: string; count: number; threats: number }> }) {
  if (!daily.length) {
    return <p className="muted">Daily scan trends will appear once URLs or text payloads are analyzed.</p>;
  }
  const maxCount = Math.max(1, ...daily.map(d => d.count));
  return (
    <div className="bar-chart" role="img" aria-label="Daily scan activity chart">
      {daily.map(day => {
        const pct = Math.max(8, Math.round((day.count / maxCount) * 100));
        const threatPct = day.count ? Math.round((day.threats / day.count) * pct) : 0;
        const label = new Date(`${day.date}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
        return (
          <div key={day.date} className="bar-col" title={`${label}: ${day.count} scans (${day.threats} suspicious/threats)`}>
            <span className="bar-value">{day.count}</span>
            <div className="bar-track">
              <div className="bar-fill" style={{ height: `${pct}%` }}>
                {threatPct > 0 && <div className="bar-threat" style={{ height: `${Math.round((day.threats / day.count) * 100)}%` }} />}
              </div>
            </div>
            <span className="bar-label">{label}</span>
          </div>
        );
      })}
    </div>
  );
}

export default function Dashboard({
  onNavigate,
  onNavigateActivityWithFilter,
  onOpenReport,
}: {
  onNavigate: (page: Page) => void;
  onNavigateActivityWithFilter: (filter: { eventType?: string; riskLevel?: string }) => void;
  onOpenReport: (scan: CompleteScanResult) => void;
}) {
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [overview, setOverview] = useState<WorkspaceOverview | null>(null);
  const [models, setModels] = useState<ModelPerformanceItem[]>([]);
  const [modelDisclaimer, setModelDisclaimer] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setError('');
    checkBackend().then(setBackendOnline);
    Promise.all([getWorkspaceOverview(), getModelsPerformance()])
      .then(([ov, perf]) => {
        setOverview(ov);
        setModels(perf.models);
        setModelDisclaimer(perf.disclaimer);
      })
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to reach workspace telemetry.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    refresh();
    window.addEventListener('security-activity-updated', refresh);
    const id = window.setInterval(refresh, 25000);
    return () => {
      window.removeEventListener('security-activity-updated', refresh);
      window.clearInterval(id);
    };
  }, [refresh]);

  const ps = overview?.protection_status;
  const stats = overview?.stats ?? {
    total_events: 0,
    total_scans: 0,
    confirmed_threats: 0,
    warnings: 0,
    allowed_urls: 0,
    blocked_urls: 0,
  };

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">CYBERSECURITY COMMAND OVERVIEW</div>
          <h1>Protection overview</h1>
          <p>Live backend health, verified extension heartbeat, persisted threat analytics, and offline model benchmarks.</p>
        </div>
        <div className="cache-actions">
          <button type="button" className="button secondary" onClick={refresh}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button type="button" className="button primary" onClick={() => onNavigate('scanner')}>
            <Shield size={16} /> Analyze a URL
          </button>
        </div>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}

      <div className="status-grid">
        <article className="panel status-panel">
          <span className={`status-icon ${backendOnline === true ? 'good' : backendOnline === false ? 'bad' : ''}`}>
            {backendOnline === false ? <AlertCircle size={19} /> : <ShieldCheck size={19} />}
          </span>
          <div>
            <span className="eyebrow">BACKEND PROTECTION ENGINE</span>
            <h2>{backendOnline === null ? 'Checking service…' : backendOnline ? 'Online & Operational' : 'Service Offline'}</h2>
            <p>
              {backendOnline
                ? `Overall status: ${ps?.overall_status || 'Backend Ready'} · Last scan: ${formatTime(ps?.last_successful_scan)}`
                : 'Cannot reach the FastAPI health endpoint. Real-time scanning is unavailable.'}
            </p>
          </div>
          <span className={`status-chip ${backendOnline ? 'status-ok' : backendOnline === false ? 'status-error' : 'status-muted'}`}>
            {backendOnline === null ? 'checking' : backendOnline ? 'online' : 'offline'}
          </span>
        </article>

        <article className="panel status-panel">
          <span className={`status-icon ${ps?.extension_connected ? 'good' : 'neutral'}`}>
            <Puzzle size={19} />
          </span>
          <div>
            <span className="eyebrow">BROWSER EXTENSION HEARTBEAT</span>
            <h2>{ps?.extension_connected ? 'Extension Connected' : 'Extension Disconnected'}</h2>
            <p>
              {ps?.extension_connected
                ? `Mode: ${ps.protection_mode} · Last sync: ${formatTime(ps.last_synchronization)}`
                : 'No active extension heartbeat received in the last 5 minutes.'}
            </p>
            <button type="button" className="text-button" onClick={() => onNavigate('extension')}>
              Manage extension <ArrowRight size={14} />
            </button>
          </div>
          <span className={`status-chip ${ps?.extension_connected ? 'status-ok' : 'status-muted'}`}>
            {ps?.extension_connected ? 'connected' : 'disconnected'}
          </span>
        </article>
      </div>

      <div className="section-heading">
        <div>
          <h2>Security statistics (last 30 days)</h2>
          <p>Click any metric card to inspect matching persisted records in Activity.</p>
        </div>
      </div>

      {loading && !overview ? (
        <div className="notice info" role="status"><Loader2 className="spin" size={16} /> Loading workspace metrics…</div>
      ) : (
        <div className="activity-stat-grid">
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({})}>
            <span className="eyebrow">TOTAL EVENTS</span>
            <span className="activity-stat-value" data-testid="activity-total">{stats.total_events}</span>
          </button>
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({ eventType: 'scan' })}>
            <span className="eyebrow">URL SCANS</span>
            <span className="activity-stat-value">{stats.total_scans}</span>
          </button>
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({ riskLevel: 'HIGH' })}>
            <span className="eyebrow">CONFIRMED THREATS</span>
            <span className="activity-stat-value text-bad">{stats.confirmed_threats}</span>
          </button>
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({ riskLevel: 'MEDIUM' })}>
            <span className="eyebrow">WARNINGS</span>
            <span className="activity-stat-value text-warn">{stats.warnings}</span>
          </button>
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({ riskLevel: 'LOW' })}>
            <span className="eyebrow">ALLOWED URLS</span>
            <span className="activity-stat-value text-good">{stats.allowed_urls}</span>
          </button>
          <button type="button" className="panel activity-stat stat-clickable" onClick={() => onNavigateActivityWithFilter({ eventType: 'block' })}>
            <span className="eyebrow">BLOCKED URLS</span>
            <span className="activity-stat-value text-bad">{stats.blocked_urls}</span>
          </button>
        </div>
      )}

      <div className="activity-detail-grid">
        <section className="panel">
          <div className="panel-heading">
            <div><h3>Risk distribution</h3><p>Persisted classification spread</p></div>
            <ShieldAlert size={17} color="#5e6d82" />
          </div>
          <RiskDonut byRisk={overview?.by_risk ?? { LOW: 0, MEDIUM: 0, HIGH: 0, UNKNOWN: 0 }} />
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div><h3>Daily scan activity</h3><p>Total scans vs flagged threats over recent days</p></div>
            <ActivityIcon size={17} color="#5e6d82" />
          </div>
          <DailyBarChart daily={overview?.daily ?? []} />
        </section>
      </div>

      <section className="panel recent-events">
        <div className="recent-events-heading">
          <div>
            <h2>Recent security events</h2>
            <p>Latest URL, text, screenshot, and extension detections.</p>
          </div>
          <button type="button" className="button secondary" onClick={() => onNavigate('analytics')}>
            View All <ArrowRight size={14} />
          </button>
        </div>

        {!overview?.recent_events?.length ? (
          <div className="empty-state compact">
            <span className="empty-icon"><Clock3 size={21} /></span>
            <h2>No recorded security events</h2>
            <p>Analyze a URL, suspicious text, or website screenshot to populate persisted telemetry.</p>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Classification</th>
                  <th>Risk</th>
                  <th>Source</th>
                  <th>Action</th>
                  <th>Timestamp</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {overview.recent_events.map(ev => (
                  <tr key={ev.scan_id}>
                    <td><strong>{ev.hostname || 'unknown'}</strong></td>
                    <td>{ev.classification}</td>
                    <td><span className={`risk-pill risk-${ev.risk_level.toLowerCase()}`}>{ev.risk_level} ({ev.risk_score})</span></td>
                    <td>{ev.source || 'dashboard'}</td>
                    <td>{ev.action_taken || (ev.allowed ? 'Allowed' : 'Blocked')}</td>
                    <td><time dateTime={ev.timestamp}>{formatTime(ev.timestamp)}</time></td>
                    <td>
                      <button type="button" className="text-button inline-btn" onClick={() => onOpenReport(ev)}>
                        <Eye size={14} /> View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {models.length > 0 && (
        <>
          <div className="section-heading">
            <div>
              <h2>Model performance (offline validation benchmarks)</h2>
              <p>{modelDisclaimer}</p>
            </div>
          </div>
          <div className="result-grid">
            {models.map(m => (
              <article key={m.model_name} className="panel">
                <div className="panel-heading">
                  <div>
                    <span className="eyebrow">{m.evaluation_date}</span>
                    <h3><Brain size={15} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />{m.model_name}</h3>
                  </div>
                  <span className="status-chip status-ok">F1 {(m.f1 * 100).toFixed(1)}%</span>
                </div>
                <p className="field-note" style={{ marginTop: 0, marginBottom: 12 }}>Dataset: {m.dataset} ({m.test_samples ?? m.samples_total} evaluated rows)</p>
                <div className="metrics-mini-grid">
                  <div><span>Accuracy</span><strong>{(m.accuracy * 100).toFixed(2)}%</strong></div>
                  <div><span>Precision</span><strong>{(m.precision * 100).toFixed(2)}%</strong></div>
                  <div><span>Recall</span><strong>{(m.recall * 100).toFixed(2)}%</strong></div>
                  <div><span>FPR</span><strong>{(m.fpr * 100).toFixed(2)}%</strong></div>
                </div>
                <div className="cm-strip">
                  <CheckCircle2 size={13} /> Confusion Matrix — TP: {m.confusion_matrix.tp}, TN: {m.confusion_matrix.tn}, FP: {m.confusion_matrix.fp}, FN: {m.confusion_matrix.fn}
                </div>
              </article>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
