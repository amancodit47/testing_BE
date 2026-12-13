import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, BarChart3, Clock3, Download, Eye, Loader2, RefreshCw, Search } from 'lucide-react';
import {
  activityExportUrl,
  getWorkspaceActivity,
  type ActivityResponse,
  type CompleteScanResult,
} from '../services/platformApi';

function formatDay(day: string) {
  const date = new Date(`${day}T00:00:00Z`);
  return Number.isNaN(date.valueOf()) ? day : date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function Analytics({
  initialFilter,
  onOpenReport,
}: {
  initialFilter?: { eventType?: string; riskLevel?: string };
  onOpenReport: (scan: CompleteScanResult) => void;
}) {
  const [data, setData] = useState<ActivityResponse | null>(null);
  const [rangePreset, setRangePreset] = useState<'1' | '7' | '30' | 'custom'>('30');
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');
  const [eventType, setEventType] = useState(initialFilter?.eventType || '');
  const [riskLevel, setRiskLevel] = useState(initialFilter?.riskLevel || '');
  const [classification, setClassification] = useState('');
  const [domainSearch, setDomainSearch] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (initialFilter) {
      setEventType(initialFilter.eventType || '');
      setRiskLevel(initialFilter.riskLevel || '');
      setPage(1);
    }
  }, [initialFilter]);

  const queryParams = useCallback(() => {
    return {
      ...(rangePreset === 'custom'
        ? {
            ...(customStart ? { start: new Date(`${customStart}T00:00:00Z`).toISOString() } : {}),
            ...(customEnd ? { end: new Date(`${customEnd}T23:59:59Z`).toISOString() } : {}),
          }
        : { days: Number(rangePreset) }),
      event_type: eventType,
      risk_level: riskLevel,
      classification,
      domain: domainSearch,
      page,
      page_size: 15,
    };
  }, [classification, customEnd, customStart, domainSearch, eventType, page, rangePreset, riskLevel]);

  const refresh = useCallback(() => {
    setLoading(true);
    setError('');
    getWorkspaceActivity(queryParams())
      .then(setData)
      .catch(err => setError(err instanceof Error ? err.message : 'Activity data is unavailable.'))
      .finally(() => setLoading(false));
  }, [queryParams]);

  useEffect(() => {
    refresh();
    window.addEventListener('security-activity-updated', refresh);
    return () => window.removeEventListener('security-activity-updated', refresh);
  }, [refresh]);

  const summary = data?.summary;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / 15));
  const daily = data?.daily ?? [];
  const maxDaily = Math.max(1, ...daily.map(d => d.count));

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">SECURITY TELEMETRY &amp; REPORTS</div>
          <h1>Security Activity</h1>
          <p>Searchable scan history, interactive time-series distribution, full report inspection, and CSV export.</p>
        </div>
        <div className="cache-actions">
          <a className="button secondary" href={activityExportUrl(queryParams())} download="spot-the-fake-activity.csv">
            <Download size={15} /> Export CSV
          </a>
          <button type="button" className="button secondary" onClick={refresh} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      <div className="activity-stat-grid">
        <article className="panel activity-stat"><span className="eyebrow">TOTAL SCANS</span><span className="activity-stat-value">{summary?.total_scans ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">CONFIRMED THREATS</span><span className="activity-stat-value text-bad">{summary?.confirmed_threats ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">WARNINGS</span><span className="activity-stat-value text-warn">{summary?.warnings ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">ALLOWED URLS</span><span className="activity-stat-value text-good">{summary?.allowed_urls ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">BLOCKED URLS</span><span className="activity-stat-value text-bad">{summary?.blocked_urls ?? 0}</span></article>
      </div>

      <div className="activity-detail-grid">
        <section className="panel activity-detail">
          <h2>Risk distribution</h2>
          <ul className="risk-distribution">
            {Object.entries(data?.by_risk ?? { LOW: 0, MEDIUM: 0, HIGH: 0, UNKNOWN: 0 }).map(([level, count]) => (
              <li key={level}>
                <span className={`risk-pill risk-${level.toLowerCase()}`}>{level}</span>
                <strong>{count}</strong>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel activity-detail">
          <h2>Daily activity</h2>
          {daily.length === 0 ? (
            <p className="muted" style={{ marginTop: 12 }}>No events in the selected time window.</p>
          ) : (
            <div className="bar-chart" style={{ marginTop: 12 }}>
              {daily.slice(-14).map(d => (
                <div key={d.date} className="bar-col" title={`${formatDay(d.date)}: ${d.count} scans`}>
                  <span className="bar-value">{d.count}</span>
                  <div className="bar-track">
                    <div className="bar-fill" style={{ height: `${Math.max(8, Math.round((d.count / maxDaily) * 100))}%` }} />
                  </div>
                  <span className="bar-label">{formatDay(d.date)}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <div className="panel cache-toolbar">
        <div className="search-input-wrap">
          <Search size={15} />
          <input
            type="search"
            placeholder="Search domain…"
            value={domainSearch}
            onChange={e => { setDomainSearch(e.target.value); setPage(1); }}
            aria-label="Search domain in activity"
          />
        </div>
        <select value={rangePreset} onChange={e => { setRangePreset(e.target.value as typeof rangePreset); setPage(1); }} aria-label="Time range">
          <option value="1">Last 24 hours</option>
          <option value="7">Last 7 days</option>
          <option value="30">Last 30 days</option>
          <option value="custom">Custom range</option>
        </select>
        <select value={eventType} onChange={e => { setEventType(e.target.value); setPage(1); }} aria-label="Filter by event type">
          <option value="">All events</option>
          <option value="scan">Scans</option>
          <option value="warning">Warnings</option>
          <option value="block">Blocks</option>
        </select>
        <select value={riskLevel} onChange={e => { setRiskLevel(e.target.value); setPage(1); }} aria-label="Filter by risk level">
          <option value="">All risk levels</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="UNKNOWN">Unknown</option>
        </select>
        <select value={classification} onChange={e => { setClassification(e.target.value); setPage(1); }} aria-label="Filter by classification">
          <option value="">All classifications</option>
          <option value="Safe">Safe</option>
          <option value="Suspicious">Suspicious</option>
          <option value="Phishing">Phishing</option>
          <option value="Unknown">Unknown</option>
        </select>
      </div>

      {rangePreset === 'custom' && (
        <div className="panel custom-date-bar">
          <label>From <input type="date" value={customStart} onChange={e => { setCustomStart(e.target.value); setPage(1); }} /></label>
          <label>To <input type="date" value={customEnd} onChange={e => { setCustomEnd(e.target.value); setPage(1); }} /></label>
        </div>
      )}

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}
      {loading && <div className="notice info"><Loader2 className="spin" size={16} /> Loading security events…</div>}

      {!loading && items.length === 0 ? (
        <div className="empty-state">
          <span className="empty-icon"><BarChart3 size={23} /></span>
          <h2>No recorded events match these filters</h2>
          <p>Run a scan in URL Analysis or visit sites with the Chrome extension active to populate activity history.</p>
        </div>
      ) : (
        <section className="panel recent-events">
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>URL / Domain</th>
                  <th>Classification</th>
                  <th>Risk Score</th>
                  <th>Risk Level</th>
                  <th>Source</th>
                  <th>Action Taken</th>
                  <th>Timestamp</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {items.map(ev => (
                  <tr key={ev.scan_id} className="clickable-row" onClick={() => onOpenReport(ev)}>
                    <td><strong>{ev.hostname || 'submission'}</strong></td>
                    <td>{ev.classification}</td>
                    <td><strong>{ev.risk_score}/100</strong></td>
                    <td><span className={`risk-pill risk-${ev.risk_level.toLowerCase()}`}>{ev.risk_level}</span></td>
                    <td>{ev.source || 'dashboard'}</td>
                    <td>{ev.action_taken || (ev.allowed ? 'Allowed' : 'Blocked')}</td>
                    <td><time dateTime={ev.timestamp}>{formatTime(ev.timestamp)}</time></td>
                    <td>
                      <button
                        type="button"
                        className="text-button inline-btn"
                        onClick={e => { e.stopPropagation(); onOpenReport(ev); }}
                      >
                        <Eye size={14} /> Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="event-pagination">
            <span>{total} matching event(s)</span>
            <div>
              <button type="button" className="button secondary" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1}>Previous</button>
              <span>Page {page} of {pageCount}</span>
              <button type="button" className="button secondary" onClick={() => setPage(p => Math.min(pageCount, p + 1))} disabled={page >= pageCount}>Next</button>
            </div>
          </div>
        </section>
      )}
      <p className="field-note"><Clock3 size={12} style={{ verticalAlign: 'text-bottom', marginRight: 4 }} /> Click any row to open the full Explainable AI scan report.</p>
    </section>
  );
}
