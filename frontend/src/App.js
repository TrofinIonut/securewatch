import React, { useEffect, useMemo, useState } from 'react';

import Dashboard from './components/Dashboard';
import SecurityPolicy from './components/SecurityPolicy';
import AuditTrail from './components/AuditTrail';
import UserManagement from './components/UserManagement';
import Diagnostics from './components/Diagnostics';
import Integrations from './components/Integrations';
import LiveMonitor from './components/LiveMonitor';
import AttackSimulator from './components/AttackSimulator';
import AttackLogs from './components/AttackLogs';
import Statistics from './components/Statistics';
import BlockedIPs from './components/BlockedIPs';
import AttackSignatures from './components/AttackSignatures';
import Whitelist from './components/Whitelist';
import Alerts from './components/Alerts';
import CsrfToken from './components/CsrfToken';
import Login from './components/Login';
import ErrorBoundary from './components/ErrorBoundary';

import api, { apiClient } from './services/api';
import { socket } from './services/socket';
import authApi, { clearStoredAuth, configureAuthHeader, getStoredAuth } from './services/auth';

import './App.css';

const NAV_ITEMS = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: '📊',
    description: 'Real-time overview of application security activity, incidents, blocked requests, and system risk.',
    component: Dashboard,
    minimumRole: 'viewer'
  },
  {
    id: 'policy',
    label: 'Security Policy',
    icon: '⚙️',
    description: 'Configure protection mode, blocking thresholds, alert severity, and enabled security modules.',
    component: SecurityPolicy,
    minimumRole: 'admin'
  },
  {
    id: 'users',
    label: 'Users',
    icon: '👥',
    description: 'Manage administrators, security analysts, read-only viewers, roles, and account status.',
    component: UserManagement,
    minimumRole: 'admin'
  },
  {
    id: 'integrations',
    label: 'Integrations',
    icon: '🔌',
    description: 'Connect external websites and backends to SecureWatch using API-key collector protection.',
    component: Integrations,
    minimumRole: 'admin'
  },
  {
    id: 'audit',
    label: 'Audit Trail',
    icon: '🧾',
    description: 'Review administrator activity, login events, policy changes, workflow actions, and analyst notes.',
    component: AuditTrail,
    minimumRole: 'admin'
  },
  {
    id: 'diagnostics',
    label: 'Diagnostics',
    icon: '🩺',
    description: 'Inspect runtime health, storage files, memory usage, backend configuration, and security modules.',
    component: Diagnostics,
    minimumRole: 'admin'
  },
  {
    id: 'live',
    label: 'Live Monitor',
    icon: '📡',
    description: 'Live event stream showing attacks, alerts, source IPs, and automated security actions.',
    component: LiveMonitor,
    minimumRole: 'viewer'
  },
  {
    id: 'logs',
    label: 'Incidents',
    icon: '📄',
    description: 'Detailed security incident records with matched rules, evidence, request data, and risk scoring.',
    component: AttackLogs,
    minimumRole: 'viewer'
  },
  {
    id: 'statistics',
    label: 'Analytics',
    icon: '📈',
    description: 'Security analytics, attack trends, detection coverage, model signals, and operational metrics.',
    component: Statistics,
    minimumRole: 'viewer'
  },
  {
    id: 'blocked',
    label: 'Blocked IPs',
    icon: '⛔',
    description: 'Manage blocked source addresses and review automatic access restrictions.',
    component: BlockedIPs,
    minimumRole: 'viewer'
  },
  {
    id: 'whitelist',
    label: 'Trusted IPs',
    icon: '✅',
    description: 'Manage trusted addresses that are allowed to bypass automatic IP blocking.',
    component: Whitelist,
    minimumRole: 'viewer'
  },
  {
    id: 'signatures',
    label: 'Signatures',
    icon: '🧬',
    description: 'Known attack fingerprints, repeated payload patterns, and adaptive detection intelligence.',
    component: AttackSignatures,
    minimumRole: 'viewer'
  },
  {
    id: 'alerts',
    label: 'Alerts',
    icon: '🔔',
    description: 'Security notifications, high-priority alerts, and analyst acknowledgement workflow.',
    component: Alerts,
    minimumRole: 'viewer'
  },
  {
    id: 'csrf',
    label: 'Request Protection',
    icon: '🔑',
    description: 'CSRF token protection status and protected request validation tools.',
    component: CsrfToken,
    minimumRole: 'viewer'
  },
  {
    id: 'simulator',
    label: 'Security Validation',
    icon: '🎯',
    description: 'Controlled internal validation tools for testing detection and blocking behavior.',
    component: AttackSimulator,
    minimumRole: 'analyst'
  }
];

const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

function normalizeRole(role) {
  const value = String(role || 'viewer').toLowerCase();

  if (ROLE_LEVELS[value]) {
    return value;
  }

  return 'viewer';
}

function canAccess(userRole, minimumRole) {
  const userLevel = ROLE_LEVELS[normalizeRole(userRole)] || 0;
  const requiredLevel = ROLE_LEVELS[normalizeRole(minimumRole)] || 0;

  return userLevel >= requiredLevel;
}

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function getStoredTab() {
  try {
    return localStorage.getItem('securewatch-active-tab') || 'dashboard';
  } catch (error) {
    return 'dashboard';
  }
}

function setStoredTab(tab) {
  try {
    localStorage.setItem('securewatch-active-tab', tab);
  } catch (error) {
    // Local storage is optional.
  }
}

function getFileTimestamp() {
  const now = new Date();

  return now.toISOString()
    .replace(/[:.]/g, '-')
    .replace('T', '_')
    .slice(0, 19);
}

function downloadBlob(data, filename, mimeType) {
  const blob = data instanceof Blob
    ? data
    : new Blob([data], { type: mimeType });

  const url = window.URL.createObjectURL(blob);
  const anchor = document.createElement('a');

  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  window.URL.revokeObjectURL(url);
}

function StatusPill({ label, status, tone = 'cyan' }) {
  return (
    <div className={`app-status-pill tone-${tone}`}>
      <span />
      <div>
        <small>{label}</small>
        <strong>{status}</strong>
      </div>
    </div>
  );
}

function App() {
  const [authState, setAuthState] = useState(() => getStoredAuth());
  const [activeTab, setActiveTab] = useState(getStoredTab);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [socketConnected, setSocketConnected] = useState(Boolean(socket?.connected));
  const [health, setHealth] = useState(null);
  const [stats, setStats] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [exporting, setExporting] = useState('');

  const isAuthenticated = Boolean(authState?.token);
  const userRole = normalizeRole(authState?.user?.role);

  const visibleNavItems = useMemo(() => {
    return NAV_ITEMS.filter(item => canAccess(userRole, item.minimumRole));
  }, [userRole]);

  const activeItem = useMemo(() => {
    const match = visibleNavItems.find(item => item.id === activeTab);

    if (match) {
      return match;
    }

    return visibleNavItems[0] || NAV_ITEMS[0];
  }, [activeTab, visibleNavItems]);

  const ActiveComponent = activeItem.component;

  const loadShellData = async () => {
    if (!isAuthenticated) {
      return;
    }

    try {
      configureAuthHeader(authState.token);

      const [healthData, statsData] = await Promise.all([
        api.security.getSystemHealth(),
        api.security.getStats()
      ]);

      setHealth(healthData);
      setStats(statsData);
      setLastUpdated(new Date());
    } catch (error) {
      if (error.response?.status === 401) {
        clearStoredAuth();
        setAuthState(null);
        return;
      }

      setHealth({
        status: 'Offline'
      });
    }
  };

  useEffect(() => {
    if (!isAuthenticated) {
      return undefined;
    }

    configureAuthHeader(authState.token);
    loadShellData();

    const interval = setInterval(() => {
      loadShellData();
    }, 15000);

    return () => clearInterval(interval);
  }, [isAuthenticated, authState?.token]);

  useEffect(() => {
    if (!visibleNavItems.some(item => item.id === activeTab)) {
      const fallbackTab = visibleNavItems[0]?.id || 'dashboard';

      setActiveTab(fallbackTab);
      setStoredTab(fallbackTab);
    }
  }, [activeTab, visibleNavItems]);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleConnect = () => setSocketConnected(true);
    const handleDisconnect = () => setSocketConnected(false);

    socket.on('connect', handleConnect);
    socket.on('disconnect', handleDisconnect);

    return () => {
      socket.off('connect', handleConnect);
      socket.off('disconnect', handleDisconnect);
    };
  }, []);

  const changeTab = (tabId) => {
    const exists = visibleNavItems.some(item => item.id === tabId);
    const nextTab = exists ? tabId : 'dashboard';

    setActiveTab(nextTab);
    setStoredTab(nextTab);
    setSidebarOpen(false);

    window.scrollTo({
      top: 0,
      behavior: 'smooth'
    });
  };

  const downloadProtectedExport = async (type) => {
    if (!authState?.token) {
      return;
    }

    try {
      setExporting(type);
      configureAuthHeader(authState.token);

      const response = await apiClient.get(`/security/export/${type}`, {
        responseType: 'blob'
      });

      if (type === 'csv') {
        downloadBlob(
          response.data,
          `securewatch-incidents-${getFileTimestamp()}.csv`,
          'text/csv;charset=utf-8'
        );
      } else {
        downloadBlob(
          response.data,
          `securewatch-incidents-${getFileTimestamp()}.json`,
          'application/json;charset=utf-8'
        );
      }
    } catch (error) {
      if (error.response?.status === 401) {
        clearStoredAuth();
        setAuthState(null);
        return;
      }

      console.error(`Failed to export ${type}:`, error);
      window.alert(`Could not export ${type.toUpperCase()} data.`);
    } finally {
      setExporting('');
    }
  };

  const openCsvExport = () => {
    downloadProtectedExport('csv');
  };

  const openJsonExport = () => {
    downloadProtectedExport('json');
  };

  const handleLogin = (nextAuthState) => {
    setAuthState(nextAuthState);
    setActiveTab('dashboard');
    setStoredTab('dashboard');
  };

  const handleLogout = async () => {
    await authApi.logout();

    setAuthState(null);
    setHealth(null);
    setStats(null);
    setActiveTab('dashboard');
    setStoredTab('dashboard');
  };

  const backendOk = String(health?.status || '').toLowerCase() === 'ok';

  if (!isAuthenticated) {
    return (
      <ErrorBoundary pageName="Login">
        <Login onLogin={handleLogin} />
      </ErrorBoundary>
    );
  }

  return (
    <div className="securewatch-app">
      <header className="app-header">
        <div className="app-header-inner">
          <button
            type="button"
            className="app-mobile-menu"
            onClick={() => setSidebarOpen(prev => !prev)}
            aria-label="Toggle navigation"
          >
            ☰
          </button>

          <div className="app-brand">
            <div className="app-brand-icon">🛡️</div>

            <div>
              <h1>SecureWatch</h1>
              <p>Application Security Monitoring</p>
            </div>
          </div>

          <div className="app-header-status">
            <StatusPill
              label="Backend"
              status={health?.status || 'Checking'}
              tone={backendOk ? 'green' : 'orange'}
            />

            <StatusPill
              label="Live Feed"
              status={socketConnected ? 'Connected' : 'Offline'}
              tone={socketConnected ? 'cyan' : 'red'}
            />

            <StatusPill
              label="Incidents"
              status={formatNumber(stats?.totalAttacks)}
              tone="purple"
            />

            <div className="app-user-menu">
              <div className="app-user-name">
                <small>{userRole}</small>
                <strong>{authState?.user?.name || authState?.user?.username || 'Admin'}</strong>
              </div>

              <button
                type="button"
                className="app-logout-btn"
                onClick={handleLogout}
              >
                Logout
              </button>
            </div>
          </div>
        </div>
      </header>

      <nav className={`app-nav ${sidebarOpen ? 'open' : ''}`}>
        <div className="app-nav-inner">
          {visibleNavItems.map(item => (
            <button
              key={item.id}
              type="button"
              className={`app-nav-item ${activeItem.id === item.id ? 'active' : ''}`}
              onClick={() => changeTab(item.id)}
            >
              <span>{item.icon}</span>
              {item.label}
            </button>
          ))}
        </div>
      </nav>

      {sidebarOpen && (
        <button
          type="button"
          className="app-mobile-backdrop"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <section className="app-page-banner">
        <div className="app-page-banner-inner">
          <div>
            <span className="app-page-eyebrow">Security Console</span>
            <h2>
              <span>{activeItem.icon}</span>
              {activeItem.label}
            </h2>
            <p>{activeItem.description}</p>
          </div>

          <div className="app-quick-actions">
            <button type="button" onClick={loadShellData}>
              Refresh Status
            </button>

            <button
              type="button"
              onClick={openCsvExport}
              disabled={Boolean(exporting)}
            >
              {exporting === 'csv' ? 'Exporting...' : 'Export CSV'}
            </button>

            <button
              type="button"
              onClick={openJsonExport}
              disabled={Boolean(exporting)}
            >
              {exporting === 'json' ? 'Exporting...' : 'Export JSON'}
            </button>

            {lastUpdated && (
              <small>
                Updated {lastUpdated.toLocaleTimeString('en-GB')}
              </small>
            )}
          </div>
        </div>
      </section>

      <main className="app-main">
        <ErrorBoundary
          key={activeItem.id}
          pageName={activeItem.label}
          onReset={() => changeTab('dashboard')}
        >
          <ActiveComponent />
        </ErrorBoundary>
      </main>

      <footer className="app-footer">
        <div>
          <strong>SecureWatch</strong>
          <span>Application security monitoring and incident response</span>
        </div>

        <div>
          <span>Role: {userRole}</span>
          <span>Backend: {health?.status || 'Unknown'}</span>
          <span>Rules: {health?.rules?.totalRules || 0}</span>
          <span>Stored logs: {formatNumber(stats?.totalStoredLogs || stats?.totalAttacks)}</span>
        </div>
      </footer>
    </div>
  );
}

export default App;