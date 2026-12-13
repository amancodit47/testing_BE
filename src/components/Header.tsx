import { useCallback, useEffect, useState } from 'react';
import { BarChart3, Bell, CheckCheck, Database, LayoutDashboard, Puzzle, Search, Shield } from 'lucide-react';
import type { Page } from '../App';
import {
  getNotifications,
  getScanDetail,
  markAllNotificationsRead,
  markNotificationRead,
  type CompleteScanResult,
  type SecurityNotification,
} from '../services/platformApi';

export default function Header({
  currentPage,
  setCurrentPage,
  onOpenScanReport,
}: {
  currentPage: Page;
  setCurrentPage: (page: Page) => void;
  onOpenScanReport: (scan: CompleteScanResult) => void;
}) {
  const [openNotifs, setOpenNotifs] = useState(false);
  const [notifications, setNotifications] = useState<SecurityNotification[]>([]);
  const [unread, setUnread] = useState(0);

  const refreshNotifications = useCallback(() => {
    getNotifications()
      .then(data => {
        setNotifications(data.items);
        setUnread(data.unread_count);
      })
      .catch(() => { /* keep silent if backend offline */ });
  }, []);

  useEffect(() => {
    refreshNotifications();
    window.addEventListener('security-activity-updated', refreshNotifications);
    const id = window.setInterval(refreshNotifications, 20000);
    return () => {
      window.removeEventListener('security-activity-updated', refreshNotifications);
      window.clearInterval(id);
    };
  }, [refreshNotifications]);

  async function handleNotifClick(item: SecurityNotification) {
    if (!item.read) {
      await markNotificationRead(item.notification_id).catch(() => {});
      refreshNotifications();
    }
    if (item.scan_id) {
      try {
        const scan = await getScanDetail(item.scan_id);
        setOpenNotifs(false);
        onOpenScanReport(scan);
      } catch {
        /* scan no longer cached */
      }
    }
  }

  async function handleMarkAllRead() {
    await markAllNotificationsRead().catch(() => {});
    refreshNotifications();
  }

  const items: { id: Page; label: string; Icon: typeof Shield }[] = [
    { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard },
    { id: 'scanner', label: 'URL Analysis', Icon: Search },
    { id: 'threats', label: 'Threat Cache', Icon: Database },
    { id: 'analytics', label: 'Activity', Icon: BarChart3 },
    { id: 'extension', label: 'Extension', Icon: Puzzle },
  ];

  return (
    <header className="topbar">
      <a
        className="brand"
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          setCurrentPage('dashboard');
        }}
      >
        <span className="brand-mark"><Shield size={20} /></span>
        <span><strong>Spot the Fake</strong><small>AI Browser Security</small></span>
      </a>

      <nav className="primary-nav" aria-label="Main navigation">
        {items.map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            aria-current={currentPage === id ? 'page' : undefined}
            className={`nav-item ${currentPage === id ? 'selected' : ''}`}
            onClick={() => setCurrentPage(id)}
          >
            <Icon size={17} aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      <div className="notif-wrap">
        <button
          type="button"
          className="notif-button"
          aria-label="Security notifications"
          aria-expanded={openNotifs}
          onClick={() => setOpenNotifs(prev => !prev)}
        >
          <Bell size={18} />
          {unread > 0 && <span className="notif-badge">{unread > 99 ? '99+' : unread}</span>}
        </button>

        {openNotifs && (
          <div className="notif-popover" role="region" aria-label="Notification center">
            <div className="notif-head">
              <strong>Security Alerts ({unread} unread)</strong>
              {unread > 0 && (
                <button type="button" className="text-button inline-btn" onClick={handleMarkAllRead}>
                  <CheckCheck size={14} /> Mark all read
                </button>
              )}
            </div>
            {notifications.length === 0 ? (
              <p className="muted notif-empty">No alerts yet. High-risk detections, blocks, and syncs appear here.</p>
            ) : (
              <ul className="notif-list">
                {notifications.slice(0, 10).map(n => (
                  <li key={n.notification_id}>
                    <button
                      type="button"
                      className={`notif-item ${n.read ? 'is-read' : 'is-unread'}`}
                      onClick={() => void handleNotifClick(n)}
                    >
                      <div className="notif-item-top">
                        <span className={`risk-pill risk-${n.severity.toLowerCase()}`}>{n.severity}</span>
                        <time>{new Date(n.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time>
                      </div>
                      <strong>{n.title}</strong>
                      <span>{n.message}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </header>
  );
}
