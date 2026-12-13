import { useState } from 'react';
import Header from './components/Header';
import Dashboard from './components/Dashboard';
import Scanner from './components/Scanner';
import ThreatDatabase from './components/ThreatDatabase';
import Analytics from './components/Analytics';
import BrowserExtension from './components/BrowserExtension';
import ScanReportModal from './components/ScanReportModal';
import type { CompleteScanResult } from './services/platformApi';

export type Page = 'dashboard' | 'scanner' | 'threats' | 'analytics' | 'extension';

export default function App() {
  const [page, setPage] = useState<Page>('dashboard');
  const [activityFilter, setActivityFilter] = useState<{ eventType?: string; riskLevel?: string } | undefined>(undefined);
  const [selectedReport, setSelectedReport] = useState<CompleteScanResult | null>(null);

  function openActivityWithFilter(filter: { eventType?: string; riskLevel?: string }) {
    setActivityFilter(filter);
    setPage('analytics');
  }

  const views = {
    dashboard: (
      <Dashboard
        onNavigate={setPage}
        onNavigateActivityWithFilter={openActivityWithFilter}
        onOpenReport={setSelectedReport}
      />
    ),
    scanner: <Scanner onOpenReport={setSelectedReport} />,
    threats: <ThreatDatabase />,
    analytics: <Analytics initialFilter={activityFilter} onOpenReport={setSelectedReport} />,
    extension: <BrowserExtension />,
  };

  return (
    <div className="app-shell">
      <Header currentPage={page} setCurrentPage={setPage} onOpenScanReport={setSelectedReport} />
      <main id="main-content" className="main-content">
        {views[page]}
      </main>
      {selectedReport && (
        <ScanReportModal scan={selectedReport} onClose={() => setSelectedReport(null)} />
      )}
    </div>
  );
}
