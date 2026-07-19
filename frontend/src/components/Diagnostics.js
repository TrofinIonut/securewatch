import React, { useEffect, useMemo, useState } from 'react';

import { apiClient } from '../services/api';
import { socket } from '../services/socket';

import './Diagnostics.css';

function toInlineText(value, fallback = 'N/A') {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }

  if (Array.isArray(value)) {
    return value.map(item => toInlineText(item, '')).filter(Boolean).join(', ');
  }

  if (typeof value === 'object') {
    try {
      return JSON.stringify(value);
    } catch (error) {
      return String(value);
    }
  }

  return String(value);
}

function formatDate(value) {
  if (!value) {
    return 'N/A';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return toInlineText(value);
  }
}

function getStatusClass(status) {
  const value = String(status || '').toLowerCase();

  if (['healthy', 'online', 'enabled', 'connected', 'ok', 'valid_json'].includes(value)) {
    return 'good';
  }

  if (['degraded', 'warning', 'initializing'].includes(value)) {
    return 'warning';
  }

  if (['disabled', 'offline', 'missing', 'error', 'failed'].includes(value)) {
    return 'bad';
  }

  return 'neutral';
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`diag25-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function StatusPill({ children, status }) {
  return (
    <span className={`diag25-pill ${getStatusClass(status || children)}`}>
      {children}
    </span>
  );
}

function SectionHeader({ eyebrow, title, description }) {
  return (
    <div className="diag25-section-header">
      <div>
        <span>{eyebrow}</span>
        <h3>{title}</h3>
        {description ? <p>{description}</p> : null}
      </div>
    </div>
  );
}

function Diagnostics() {
  const [diagnostics, setDiagnostics] = useState(null);
  const [socketConnected, setSocketConnected] = useState(Boolean(socket?.connected));
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState('');

  const loadDiagnostics = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const response = await apiClient.get('/diagnostics');

      setDiagnostics(response.data);
      setLastUpdated(new Date());
    } catch (requestError) {
      console.error('Could not load diagnostics:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load diagnostics.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadDiagnostics();

    const interval = setInterval(() => {
      loadDiagnostics({ silent: true });
    }, 15000);

    return () => clearInterval(interval);
  }, []);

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

  const runtime = diagnostics?.runtime || {};
  const storage = diagnostics?.storage || {};
  const files = storage.files || [];
  const modules = diagnostics?.modules || [];

  const storageStats = useMemo(() => {
    return {
      totalFiles: files.length,
      existingFiles: files.filter(file => file.exists).length,
      validJsonFiles: files.filter(file => file.validJson).length,
      missingFiles: files.filter(file => !file.exists).length,
      invalidJsonFiles: files.filter(file => file.exists && !file.validJson).length
    };
  }, [files]);

  if (loading) {
    return (
      <div className="diag25-page">
        <div className="diag25-loading">
          <div className="diag25-spinner" />
          <h2>Loading diagnostics...</h2>
          <p>Inspecting runtime, storage files, modules, and backend health.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="diag25-page">
      <section className="diag25-hero">
        <div>
          <span className="diag25-eyebrow">System Administration</span>
          <h2>System Diagnostics</h2>
          <p>
            Inspect SecureWatch runtime status, storage files, memory usage,
            backend configuration, and enabled security modules.
          </p>
        </div>

        <div className="diag25-hero-actions">
          <button type="button" onClick={() => loadDiagnostics()}>
            {refreshing ? 'Refreshing...' : 'Refresh Diagnostics'}
          </button>

          {lastUpdated ? (
            <small>Updated {lastUpdated.toLocaleTimeString('en-GB')}</small>
          ) : null}
        </div>
      </section>

      {error ? <div className="diag25-error">{error}</div> : null}

      <section className="diag25-stat-grid">
        <StatCard
          label="Overall Status"
          value={toInlineText(diagnostics?.overallStatus)}
          subtext="backend diagnostics"
          tone={diagnostics?.overallStatus === 'healthy' ? 'green' : 'orange'}
        />

        <StatCard
          label="Backend Uptime"
          value={toInlineText(runtime.uptimeFormatted)}
          subtext={`PID ${toInlineText(runtime.pid)}`}
          tone="cyan"
        />

        <StatCard
          label="Socket Feed"
          value={socketConnected ? 'Connected' : 'Offline'}
          subtext="frontend live connection"
          tone={socketConnected ? 'green' : 'red'}
        />

        <StatCard
          label="Storage Files"
          value={`${storageStats.existingFiles}/${storageStats.totalFiles}`}
          subtext={`${storageStats.invalidJsonFiles} invalid JSON`}
          tone={storageStats.invalidJsonFiles === 0 ? 'green' : 'red'}
        />

        <StatCard
          label="Memory Used"
          value={toInlineText(runtime.memory?.heapUsedFormatted)}
          subtext={`RSS ${toInlineText(runtime.memory?.rssFormatted)}`}
          tone="purple"
        />
      </section>

      <div className="diag25-layout">
        <section className="diag25-left-column">
          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Runtime"
              title="Backend Runtime"
              description="Node.js process and environment information."
            />

            <div className="diag25-detail-grid">
              <div>
                <span>Node Version</span>
                <strong>{toInlineText(runtime.nodeVersion)}</strong>
              </div>

              <div>
                <span>Environment</span>
                <strong>{toInlineText(runtime.environment)}</strong>
              </div>

              <div>
                <span>Platform</span>
                <strong>{toInlineText(runtime.platform)} / {toInlineText(runtime.architecture)}</strong>
              </div>

              <div>
                <span>Port</span>
                <strong>{toInlineText(runtime.port)}</strong>
              </div>

              <div>
                <span>Frontend Origin</span>
                <strong>{toInlineText(runtime.frontendOrigin)}</strong>
              </div>

              <div>
                <span>Trust Proxy</span>
                <strong>{toInlineText(runtime.trustProxy)}</strong>
              </div>

              <div>
                <span>Auth Disabled</span>
                <strong>{runtime.authDisabled ? 'Yes' : 'No'}</strong>
              </div>

              <div>
                <span>Package</span>
                <strong>{toInlineText(diagnostics?.package?.name)} {toInlineText(diagnostics?.package?.version)}</strong>
              </div>
            </div>
          </div>

          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Storage"
              title="Persistence Files"
              description="Local JSON files used by SecureWatch."
            />

            <div className="diag25-table-wrap">
              <table className="diag25-table">
                <thead>
                  <tr>
                    <th>File</th>
                    <th>Status</th>
                    <th>JSON</th>
                    <th>Size</th>
                    <th>Modified</th>
                    <th>Summary</th>
                  </tr>
                </thead>

                <tbody>
                  {files.map(file => (
                    <tr key={file.key}>
                      <td>
                        <strong>{file.label}</strong>
                        <span>{file.filename}</span>
                      </td>

                      <td>
                        <StatusPill status={file.exists ? 'enabled' : 'missing'}>
                          {file.exists ? 'Exists' : 'Missing'}
                        </StatusPill>
                      </td>

                      <td>
                        <StatusPill status={file.validJson ? 'valid_json' : 'warning'}>
                          {file.validJson ? 'Valid' : 'Invalid'}
                        </StatusPill>
                      </td>

                      <td>{toInlineText(file.sizeFormatted)}</td>
                      <td>{formatDate(file.modifiedAt)}</td>
                      <td>{toInlineText(file.summary)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Modules"
              title="Security Modules"
              description="Mounted SecureWatch protection and administration modules."
            />

            <div className="diag25-module-grid">
              {modules.map(module => (
                <div key={module.key} className="diag25-module-card">
                  <div>
                    <strong>{module.label}</strong>
                    <StatusPill status={module.status}>{module.status}</StatusPill>
                  </div>

                  <p>{module.description}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        <aside className="diag25-right-column">
          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Memory"
              title="Process Memory"
              description="Current Node.js process memory usage."
            />

            <div className="diag25-metric-list">
              <div>
                <span>RSS</span>
                <strong>{toInlineText(runtime.memory?.rssFormatted)}</strong>
              </div>

              <div>
                <span>Heap Total</span>
                <strong>{toInlineText(runtime.memory?.heapTotalFormatted)}</strong>
              </div>

              <div>
                <span>Heap Used</span>
                <strong>{toInlineText(runtime.memory?.heapUsedFormatted)}</strong>
              </div>

              <div>
                <span>External</span>
                <strong>{toInlineText(runtime.memory?.externalFormatted)}</strong>
              </div>
            </div>
          </div>

          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Host"
              title="Host Machine"
              description="Operating system and machine resources."
            />

            <div className="diag25-metric-list">
              <div>
                <span>Hostname</span>
                <strong>{toInlineText(runtime.host?.hostname)}</strong>
              </div>

              <div>
                <span>OS</span>
                <strong>{toInlineText(runtime.host?.type)} {toInlineText(runtime.host?.release)}</strong>
              </div>

              <div>
                <span>CPUs</span>
                <strong>{toInlineText(runtime.host?.cpus)}</strong>
              </div>

              <div>
                <span>Total Memory</span>
                <strong>{toInlineText(runtime.host?.totalMemoryFormatted)}</strong>
              </div>

              <div>
                <span>Free Memory</span>
                <strong>{toInlineText(runtime.host?.freeMemoryFormatted)}</strong>
              </div>
            </div>
          </div>

          <div className="diag25-panel">
            <SectionHeader
              eyebrow="Summary"
              title="Storage Summary"
              description="Quick health view of SecureWatch JSON persistence."
            />

            <div className="diag25-metric-list">
              <div>
                <span>Total Size</span>
                <strong>{toInlineText(storage.totalSizeFormatted)}</strong>
              </div>

              <div>
                <span>Existing Files</span>
                <strong>{storageStats.existingFiles}</strong>
              </div>

              <div>
                <span>Missing Files</span>
                <strong>{storageStats.missingFiles}</strong>
              </div>

              <div>
                <span>Valid JSON</span>
                <strong>{storageStats.validJsonFiles}</strong>
              </div>

              <div>
                <span>Invalid JSON</span>
                <strong>{storageStats.invalidJsonFiles}</strong>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}

export default Diagnostics;