import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Check, Download, Loader2, Puzzle, RefreshCw, Settings2, ShieldCheck } from 'lucide-react';
import { getExtensionStatus, type ExtensionStatus } from '../services/platformApi';

function formatTime(value: string | null | undefined) {
  if (!value) return 'Never';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function BrowserExtension() {
  const [status, setStatus] = useState<ExtensionStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setLoading(true);
    setError('');
    getExtensionStatus()
      .then(setStatus)
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to fetch extension heartbeat status.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    refresh();
    const id = window.setInterval(refresh, 15000);
    return () => window.clearInterval(id);
  }, [refresh]);

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">CHROME MANIFEST V3 EXTENSION</div>
          <h1>Browser Extension &amp; Connectivity</h1>
          <p>Download the extension package, inspect live heartbeat telemetry, and configure browser protection.</p>
        </div>
        <div className="toolbar-actions">
          <a
            href="/spot-the-fake-extension.zip"
            download="spot-the-fake-extension.zip"
            className="button primary"
          >
            <Download size={15} /> Download Extension (.zip)
          </a>
          <button type="button" className="button secondary" onClick={refresh} disabled={loading}>
            <RefreshCw size={15} /> Refresh Status
          </button>
        </div>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}
      {loading && !status && <div className="notice info"><Loader2 className="spin" size={16} /> Checking extension heartbeat…</div>}

      <article className="panel extension-intro">
        <span className={`status-icon ${status?.connected ? 'good' : 'neutral'}`}>
          {status?.connected ? <ShieldCheck size={21} /> : <Puzzle size={21} />}
        </span>
        <div>
          <span className="eyebrow">AUTHENTICATED HEARTBEAT STATUS</span>
          <h2>{status?.connected ? `Extension Connected (v${status.extension_version || '2.1.0'})` : 'Extension Not Currently Connected'}</h2>
          <p>
            {status?.connected
              ? 'The Chrome extension service worker sent a live heartbeat within the last 5 minutes.'
              : 'Connectivity is verified strictly via extension heartbeats (never assumed from opening the dashboard). Open the extension popup or settings and click "Sync cache" to test connectivity.'}
          </p>
        </div>
        <span className={`status-chip ${status?.connected ? 'status-ok' : 'status-muted'}`}>
          {status?.connected ? 'connected' : 'disconnected'}
        </span>
      </article>

      {status && (
        <div className="activity-stat-grid" style={{ marginTop: 14 }}>
          <article className="panel activity-stat"><span className="eyebrow">PROTECTION MODE</span><span className="activity-stat-sub">{status.policy_mode}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">EXTENSION VERSION</span><span className="activity-stat-sub">{status.extension_version || 'Not reported'}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">ACTIVE BLOCK RULES</span><span className="activity-stat-value">{status.active_rules_count}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">LAST HEARTBEAT</span><span className="activity-stat-sub">{formatTime(status.last_heartbeat)}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">LAST CACHE SYNC</span><span className="activity-stat-sub">{formatTime(status.last_sync)}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">BROWSER / DEVICE</span><span className="activity-stat-sub">{status.browser_info ? status.browser_info.slice(0, 42) : 'Unavailable'}</span></article>
        </div>
      )}

      <div className="steps-grid">
        <article className="panel step-card">
          <span className="step-number">01</span>
          <h3>Download &amp; Extract ZIP</h3>
          <p>Download the ready-to-unpack bundle and extract it to a local folder.</p>
          <a
            href="/spot-the-fake-extension.zip"
            download="spot-the-fake-extension.zip"
            className="button secondary"
            style={{ marginTop: 12 }}
          >
            <Download size={14} /> spot-the-fake-extension.zip
          </a>
        </article>
        <article className="panel step-card">
          <span className="step-number">02</span>
          <h3>Load Unpacked in Browser</h3>
          <p>Open <code>chrome://extensions</code> or <code>edge://extensions</code>, turn on <strong>Developer mode</strong>, click <strong>Load unpacked</strong>, and pick the extracted folder.</p>
        </article>
        <article className="panel step-card">
          <span className="step-number">03</span>
          <h3>Verify Heartbeat &amp; Sync</h3>
          <p>Open extension <strong>Settings</strong>, set Backend API URL (<code>http://127.0.0.1:8000</code> locally or your Render URL), and click <strong>Sync &amp; Send Heartbeat Now</strong>.</p>
        </article>
      </div>

      <div className="notice info">
        <Settings2 size={18} />
        <span>
          Troubleshooting: Ensure FastAPI is running on port 8000, confirm no firewall blocks localhost requests, and run the built-in <strong>Chrome Runtime Test</strong> inside Extension Settings to verify Declarative Net Request blocking safely on a <code>.invalid</code> test URL.
        </span>
      </div>

      <div className="section-heading">
        <div><h2>Real-Time Extension Capabilities</h2><p>Verified features in the current Manifest V3 implementation.</p></div>
      </div>
      <div className="capability-list">
        <span><Check size={16} /> Real-time navigation precheck &amp; deduplication</span>
        <span><Check size={16} /> Configurable Strict Block / Warn &amp; Confirm / Advisory policies</span>
        <span><Check size={16} /> Isolated “Check Before Opening” gate tab</span>
        <span><Check size={16} /> Tab-scoped two-step one-time bypass with DNR rules</span>
        <span><Check size={16} /> Privacy-minimized DOM &amp; form signal inspection</span>
        <span><Check size={16} /> Automatic heartbeat &amp; threat cache synchronization</span>
      </div>
    </section>
  );
}
