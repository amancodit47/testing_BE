import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Database, Eye, Loader2, RefreshCw, Search, ShieldAlert, Trash2, X } from 'lucide-react';
import {
  clearWorkspaceThreatCache,
  deleteWorkspaceThreatEntry,
  getWorkspaceThreatCache,
  type ThreatCacheItem,
  type ThreatCacheResponse,
} from '../services/platformApi';

function formatDate(value: string | null | undefined) {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function ThreatDatabase() {
  const [data, setData] = useState<ThreatCacheResponse | null>(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [selected, setSelected] = useState<ThreatCacheItem | null>(null);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setLoading(true);
    setError('');
    getWorkspaceThreatCache({
      search,
      risk_level: riskFilter,
      category: categoryFilter,
      status: statusFilter,
      page,
      page_size: 15,
    })
      .then(setData)
      .catch(err => setError(err instanceof Error ? err.message : 'Threat cache is unavailable.'))
      .finally(() => setLoading(false));
  }, [categoryFilter, page, riskFilter, search, statusFilter]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function removeEntry(cacheId: string) {
    setBusy(true);
    try {
      await deleteWorkspaceThreatEntry(cacheId);
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove cache entry.');
    } finally {
      setBusy(false);
    }
  }

  async function handleClearAll() {
    setBusy(true);
    try {
      await clearWorkspaceThreatCache();
      setConfirmClear(false);
      setPage(1);
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to clear threat cache.');
    } finally {
      setBusy(false);
    }
  }

  const summary = data?.summary;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / 15));

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">THREAT INTELLIGENCE CACHE</div>
          <h1>Threat Cache</h1>
          <p>Persisted domain threat metadata synchronized from scans and the Chrome extension.</p>
        </div>
        <div className="cache-actions">
          <button type="button" className="button secondary" onClick={refresh} disabled={loading || busy}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button type="button" className="button secondary" onClick={() => setConfirmClear(true)} disabled={!summary?.total || busy}>
            Clear cache
          </button>
        </div>
      </div>

      {confirmClear && (
        <div className="notice error" role="alertdialog" aria-label="Confirm clear cache">
          <ShieldAlert size={18} />
          <div style={{ flex: 1 }}>
            <strong>Clear all {summary?.total ?? 0} cached threat records?</strong> This removes cached domain intelligence until new scans or extension syncs repopulate it.
          </div>
          <div className="cache-actions">
            <button type="button" className="button primary" onClick={handleClearAll} disabled={busy}>Confirm Clear</button>
            <button type="button" className="button secondary" onClick={() => setConfirmClear(false)}>Cancel</button>
          </div>
        </div>
      )}

      <div className="activity-stat-grid">
        <article className="panel activity-stat"><span className="eyebrow">TOTAL CACHED</span><span className="activity-stat-value">{summary?.total ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">CONFIRMED MALICIOUS</span><span className="activity-stat-value text-bad">{summary?.confirmed_malicious ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">SUSPICIOUS</span><span className="activity-stat-value text-warn">{summary?.suspicious ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">TRUSTED</span><span className="activity-stat-value text-good">{summary?.trusted ?? 0}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">CACHE FRESHNESS</span><span className="activity-stat-value">{summary?.freshness_percent ?? 100}%</span></article>
        <article className="panel activity-stat"><span className="eyebrow">LAST SYNC</span><span className="activity-stat-sub">{summary?.last_sync ? formatDate(summary.last_sync) : 'Pending'}</span></article>
      </div>

      <div className="panel cache-toolbar">
        <div className="search-input-wrap">
          <Search size={15} />
          <input
            type="search"
            placeholder="Search domain / hostname…"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(1); }}
            aria-label="Search cached domains"
          />
        </div>
        <select value={riskFilter} onChange={e => { setRiskFilter(e.target.value); setPage(1); }} aria-label="Filter by risk level">
          <option value="">All risk levels</option>
          <option value="HIGH">High risk</option>
          <option value="MEDIUM">Medium risk</option>
          <option value="LOW">Low risk</option>
        </select>
        <select value={categoryFilter} onChange={e => { setCategoryFilter(e.target.value); setPage(1); }} aria-label="Filter by category">
          <option value="">All categories</option>
          <option value="phishing">Phishing</option>
          <option value="malware">Malware</option>
          <option value="suspicious">Suspicious</option>
          <option value="trusted">Trusted</option>
        </select>
        <select value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setPage(1); }} aria-label="Filter by freshness status">
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="expired">Expired</option>
        </select>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}
      {loading && <div className="notice info"><Loader2 className="spin" size={16} /> Loading threat cache…</div>}

      {!loading && items.length === 0 ? (
        <div className="empty-state">
          <span className="empty-icon"><Database size={23} /></span>
          <h2>No cached threat entries match these filters</h2>
          <p>Run URL scans or synchronize the Chrome extension to populate verified threat intelligence metadata.</p>
        </div>
      ) : (
        <section className="panel recent-events">
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Category</th>
                  <th>Risk</th>
                  <th>Source</th>
                  <th>First Detected</th>
                  <th>Expiration</th>
                  <th>Verification</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map(entry => (
                  <tr key={entry.cache_id}>
                    <td><strong>{entry.hostname}</strong></td>
                    <td style={{ textTransform: 'capitalize' }}>{entry.category}</td>
                    <td><span className={`risk-pill risk-${entry.risk_level.toLowerCase()}`}>{entry.risk_level}</span></td>
                    <td>{entry.source}</td>
                    <td>{formatDate(entry.first_detected)}</td>
                    <td>{formatDate(entry.expires_at)}</td>
                    <td><span className={`cache-status cache-${entry.status}`}>{entry.verification_status} ({entry.status})</span></td>
                    <td>
                      <div className="table-actions">
                        <button type="button" className="text-button inline-btn" onClick={() => setSelected(entry)} aria-label={`Inspect ${entry.hostname}`}>
                          <Eye size={14} /> Details
                        </button>
                        <button type="button" className="icon-button" onClick={() => void removeEntry(entry.cache_id)} disabled={busy} aria-label={`Delete ${entry.hostname}`}>
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="event-pagination">
            <span>{total} matching records</span>
            <div>
              <button type="button" className="button secondary" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1}>Previous</button>
              <span>Page {page} of {pageCount}</span>
              <button type="button" className="button secondary" onClick={() => setPage(p => Math.min(pageCount, p + 1))} disabled={page >= pageCount}>Next</button>
            </div>
          </div>
        </section>
      )}

      {selected && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Threat cache entry details">
          <div className="modal-card">
            <div className="modal-header">
              <div className="modal-title-group">
                <span className={`risk-pill risk-${selected.risk_level.toLowerCase()}`}>{selected.risk_level}</span>
                <h2>{selected.hostname}</h2>
              </div>
              <button type="button" className="icon-close" onClick={() => setSelected(null)} aria-label="Close details"><X size={18} /></button>
            </div>
            <div className="modal-body">
              <div className="detail-row"><span>Category</span><strong style={{ textTransform: 'capitalize' }}>{selected.category}</strong></div>
              <div className="detail-row"><span>Verification Status</span><strong>{selected.verification_status} ({selected.status})</strong></div>
              <div className="detail-row"><span>Risk Score</span><strong>{selected.risk_score}/100</strong></div>
              <div className="detail-row"><span>Detection Source</span><strong>{selected.source}</strong></div>
              <div className="detail-row"><span>First Detected</span><strong>{formatDate(selected.first_detected)}</strong></div>
              <div className="detail-row"><span>Last Updated</span><strong>{formatDate(selected.last_updated)}</strong></div>
              <div className="detail-row"><span>Expires At</span><strong>{formatDate(selected.expires_at)}</strong></div>
              <h3 style={{ marginTop: 16 }}>Reasons</h3>
              <ul className="reason-list" style={{ marginTop: 8 }}>
                {(selected.reasons || []).map((r, i) => <li key={i}><span className="reason-dot" /><span>{r}</span></li>)}
              </ul>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
