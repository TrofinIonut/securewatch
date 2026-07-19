import React, { useEffect, useMemo, useState } from 'react';

import api, { apiClient } from '../services/api';
import { socket } from '../services/socket';
import { getStoredAuth } from '../services/auth';

import './Dashboard.css';

function isObject(value) {
  return value !== null && typeof value === 'object';
}

function toInlineText(value, fallback = 'N/A') {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }

  if (Array.isArray(value)) {
    return value.map(item => toInlineText(item, '')).filter(Boolean).join(', ');
  }

  if (isObject(value)) {
    try {
      return JSON.stringify(value);
    } catch (error) {
      return String(value);
    }
  }

  return String(value);
}

function formatNumber(value) {
  const numberValue = Number(value || 0);

  if (Number.isNaN(numberValue)) {
    return '0';
  }

  return numberValue.toLocaleString();
}

function formatDate(value) {
  if (!value) {
    return 'N/A';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return toInlineText(value);
  }
}

function safeArray(value) {
  if (!value) {
    return [];
  }

  if (Array.isArray(value)) {
    return value;
  }

  return [value];
}

function extractList(payload, keys = []) {
  if (Array.isArray(payload)) {
    return payload;
  }

  for (const key of keys) {
    if (Array.isArray(payload?.[key])) {
      return payload[key];
    }
  }

  if (Array.isArray(payload?.data)) {
    return payload.data;
  }

  if (Array.isArray(payload?.items)) {
    return payload.items;
  }

  if (Array.isArray(payload?.results)) {
    return payload.results;
  }

  return [];
}

function unwrap(payload, key) {
  if (!payload) {
    return null;
  }

  if (key && payload[key]) {
    return payload[key];
  }

  return payload;
}

function getUserRole() {
  const auth = getStoredAuth();
  return String(auth?.user?.role || 'viewer').toLowerCase();
}

function getUserName() {
  const auth = getStoredAuth();
  return auth?.user?.name || auth?.user?.username || 'SecureWatch User';
}

function getSeverityClass(value) {
  return String(value || 'info').toLowerCase().replace(/_/g, '-');
}

function getHealthStatus(health) {
  const status = String(health?.status || health?.overallStatus || '').toLowerCase();

  if (status === 'ok' || status === 'healthy' || status === 'online') {
    return 'Online';
  }

  if (!status) {
    return 'Checking';
  }

  return toInlineText(health?.status || health?.overallStatus);
}

function getStatValue(stats, keys, fallback = 0) {
  for (const key of keys) {
    if (stats?.[key] !== undefined && stats?.[key] !== null) {
      return stats[key];
    }
  }

  return fallback;
}

function getAttackCount(stats) {
  return getStatValue(stats, [
    'totalAttacks',
    'totalAttackLogs',
    'totalLogs',
    'totalStoredLogs',
    'attacks',
    'incidents'
  ]);
}

function getBlockedCount(stats) {
  return getStatValue(stats, [
    'blockedRequests',
    'blockedCount',
    'totalBlocked',
    'blocked'
  ]);
}

function getHighRiskCount(stats) {
  return getStatValue(stats, [
    'criticalAttacks',
    'highRisk',
    'highRiskEvents',
    'critical',
    'highSeverity'
  ]);
}

function getAllowedCount(stats) {
  return getStatValue(stats, [
    'allowedRequests',
    'allowedCount',
    'allowed'
  ]);
}

function getRecentLogs(payload) {
  return extractList(payload, ['logs', 'recentLogs', 'incidents', 'attacks'])
    .slice(0, 8);
}

function getRecentLogTitle(log) {
  if (Array.isArray(log?.attackTypes) && log.attackTypes.length > 0) {
    return log.attackTypes.join(', ');
  }

  return toInlineText(
    log?.attackType ||
    log?.type ||
    log?.category ||
    'Security Event'
  );
}

function getRecentLogIp(log) {
  return toInlineText(
    log?.ip ||
    log?.ipAddress ||
    log?.sourceIp ||
    log?.clientIp ||
    'unknown'
  );
}

function getRecentLogEndpoint(log) {
  return toInlineText(
    log?.endpoint ||
    log?.path ||
    log?.url ||
    log?.originalUrl ||
    log?.request?.url ||
    'unknown'
  );
}

function getRecentLogTimestamp(log) {
  return log?.timestamp || log?.createdAt || log?.detectedAt || log?.time || null;
}

function getRecentLogSeverity(log) {
  return String(log?.severity || log?.riskLevel || 'medium').toLowerCase();
}

function countActiveModules(policySummary) {
  const modules = policySummary?.activeModules || {};

  return Object.values(modules).filter(Boolean).length;
}

function MiniStat({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`dash24-mini-stat tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function StatusCard({ icon, label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`dash24-status-card tone-${tone}`}>
      <div className="dash24-status-icon">{icon}</div>

      <div>
        <span>{label}</span>
        <strong>{value}</strong>
        {subtext ? <p>{subtext}</p> : null}
      </div>
    </div>
  );
}

function SectionHeader({ eyebrow, title, description }) {
  return (
    <div className="dash24-section-header">
      <div>
        <span>{eyebrow}</span>
        <h3>{title}</h3>
        {description ? <p>{description}</p> : null}
      </div>
    </div>
  );
}

function ProgressBar({ label, value, max = 100, tone = 'cyan' }) {
  const safeValue = Number(value || 0);
  const safeMax = Number(max || 100);
  const width = Math.max(0, Math.min((safeValue / safeMax) * 100, 100));

  return (
    <div className="dash24-progress-row">
      <div>
        <span>{label}</span>
        <strong>{formatNumber(safeValue)}</strong>
      </div>

      <div className="dash24-progress-track">
        <div className={`dash24-progress-fill tone-${tone}`} style={{ width: `${width}%` }} />
      </div>
    </div>
  );
}

function RestrictedCard({ title, description }) {
  return (
    <div className="dash24-restricted">
      <strong>{title}</strong>
      <p>{description}</p>
    </div>
  );
}

function Dashboard() {
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [health, setHealth] = useState(null);
  const [stats, setStats] = useState(null);
  const [policySummary, setPolicySummary] = useState(null);
  const [incidentWorkflowStats, setIncidentWorkflowStats] = useState(null);
  const [alertWorkflowStats, setAlertWorkflowStats] = useState(null);
  const [auditEvents, setAuditEvents] = useState([]);
  const [users, setUsers] = useState([]);
  const [recentLogs, setRecentLogs] = useState([]);
  const [detectionMatrix, setDetectionMatrix] = useState(null);

  const [restricted, setRestricted] = useState({
    policy: false,
    workflows: false,
    audit: false,
    users: false
  });

  const [socketConnected, setSocketConnected] = useState(Boolean(socket?.connected));
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState('');

  const role = getUserRole();
  const userName = getUserName();

  const loadDashboard = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const results = await Promise.allSettled([
        api.security.getSystemHealth(),
        api.security.getStats(),
        api.security.getRecentLogs ? api.security.getRecentLogs(8) : apiClient.get('/security/recent', { params: { limit: 8 } }),
        api.security.getDetectionMatrix ? api.security.getDetectionMatrix() : apiClient.get('/security/detection-matrix'),
        apiClient.get('/policy/summary'),
        apiClient.get('/workflow/stats'),
        apiClient.get('/alert-workflow/stats'),
        apiClient.get('/audit', { params: { limit: 8 } }),
        apiClient.get('/users')
      ]);

      const [
        healthResult,
        statsResult,
        recentResult,
        matrixResult,
        policyResult,
        incidentWorkflowResult,
        alertWorkflowResult,
        auditResult,
        usersResult
      ] = results;

      if (healthResult.status === 'fulfilled') {
        setHealth(unwrap(healthResult.value));
      }

      if (statsResult.status === 'fulfilled') {
        setStats(unwrap(statsResult.value));
      }

      if (recentResult.status === 'fulfilled') {
        const value = recentResult.value?.data || recentResult.value;
        setRecentLogs(getRecentLogs(value));
      }

      if (matrixResult.status === 'fulfilled') {
        setDetectionMatrix(unwrap(matrixResult.value?.data || matrixResult.value, 'matrix') || matrixResult.value?.data || matrixResult.value);
      }

      if (policyResult.status === 'fulfilled') {
        setPolicySummary(policyResult.value.data?.summary || policyResult.value.data || null);
        setRestricted(prev => ({ ...prev, policy: false }));
      } else {
        setPolicySummary(null);
        setRestricted(prev => ({ ...prev, policy: true }));
      }

      if (incidentWorkflowResult.status === 'fulfilled') {
        setIncidentWorkflowStats(incidentWorkflowResult.value.data?.stats || null);
        setRestricted(prev => ({ ...prev, workflows: false }));
      } else {
        setIncidentWorkflowStats(null);
        setRestricted(prev => ({ ...prev, workflows: true }));
      }

      if (alertWorkflowResult.status === 'fulfilled') {
        setAlertWorkflowStats(alertWorkflowResult.value.data?.stats || null);
      } else {
        setAlertWorkflowStats(null);
      }

      if (auditResult.status === 'fulfilled') {
        const events = extractList(auditResult.value.data, ['events']);
        setAuditEvents(events);
        setRestricted(prev => ({ ...prev, audit: false }));
      } else {
        setAuditEvents([]);
        setRestricted(prev => ({ ...prev, audit: true }));
      }

      if (usersResult.status === 'fulfilled') {
        setUsers(extractList(usersResult.value.data, ['users']));
        setRestricted(prev => ({ ...prev, users: false }));
      } else {
        setUsers([]);
        setRestricted(prev => ({ ...prev, users: true }));
      }

      setLastUpdated(new Date());
    } catch (requestError) {
      console.error('Dashboard load failed:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load dashboard data.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadDashboard();

    const interval = setInterval(() => {
      loadDashboard({ silent: true });
    }, 15000);

    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleConnect = () => setSocketConnected(true);
    const handleDisconnect = () => setSocketConnected(false);

    const handleSecurityEvent = () => {
      loadDashboard({ silent: true });
    };

    socket.on('connect', handleConnect);
    socket.on('disconnect', handleDisconnect);
    socket.on('attack-detected', handleSecurityEvent);
    socket.on('new-alert', handleSecurityEvent);
    socket.on('ip-blocked', handleSecurityEvent);

    return () => {
      socket.off('connect', handleConnect);
      socket.off('disconnect', handleDisconnect);
      socket.off('attack-detected', handleSecurityEvent);
      socket.off('new-alert', handleSecurityEvent);
      socket.off('ip-blocked', handleSecurityEvent);
    };
  }, []);

  const commandStats = useMemo(() => {
    return {
      totalAttacks: getAttackCount(stats),
      blocked: getBlockedCount(stats),
      highRisk: getHighRiskCount(stats),
      allowed: getAllowedCount(stats),
      openIncidents: incidentWorkflowStats?.open || 0,
      investigatingIncidents: incidentWorkflowStats?.investigating || 0,
      openAlerts: alertWorkflowStats?.open || 0,
      acknowledgedAlerts: alertWorkflowStats?.acknowledged || 0,
      activeUsers: users.filter(user => user.isActive).length,
      totalUsers: users.length
    };
  }, [stats, incidentWorkflowStats, alertWorkflowStats, users]);

  const attackDistribution = useMemo(() => {
    const source =
      stats?.attackDistribution ||
      stats?.attackTypes ||
      stats?.byAttackType ||
      stats?.byType ||
      {};

    if (Array.isArray(source)) {
      return source.slice(0, 6).map(item => ({
        label: toInlineText(item.type || item.attackType || item.name || item.label || 'Unknown'),
        value: Number(item.count || item.value || item.total || 0)
      }));
    }

    if (isObject(source)) {
      return Object.entries(source)
        .map(([label, value]) => ({
          label,
          value: Number(value || 0)
        }))
        .sort((a, b) => b.value - a.value)
        .slice(0, 6);
    }

    return [];
  }, [stats]);

  const maxAttackDistribution = Math.max(...attackDistribution.map(item => item.value), 1);

  const moduleRows = useMemo(() => {
    const modules = policySummary?.activeModules || {};

    return [
      {
        label: 'Rate Limiting',
        enabled: modules.rateLimit
      },
      {
        label: 'CSRF Protection',
        enabled: modules.csrf
      },
      {
        label: 'Learning Model',
        enabled: modules.learningModel
      },
      {
        label: 'Signatures',
        enabled: modules.signatures
      },
      {
        label: 'Behavior Analysis',
        enabled: modules.behaviorAnalysis
      },
      {
        label: 'Honeypots',
        enabled: modules.honeypots
      }
    ];
  }, [policySummary]);

  const systemModules = useMemo(() => {
    const rules = health?.rules || {};
    const model = health?.model || health?.learningModel || {};
    const storage = health?.storage || {};

    return [
      {
        label: 'Backend API',
        value: getHealthStatus(health),
        ok: getHealthStatus(health) === 'Online'
      },
      {
        label: 'Socket Feed',
        value: socketConnected ? 'Connected' : 'Offline',
        ok: socketConnected
      },
      {
        label: 'Detection Rules',
        value: `${formatNumber(rules.totalRules || rules.count || detectionMatrix?.totalRules || 0)} rules`,
        ok: true
      },
      {
        label: 'Learning Model',
        value: model.enabled === false ? 'Disabled' : 'Available',
        ok: model.enabled !== false
      },
      {
        label: 'Storage',
        value: storage.type || health?.persistence || 'JSON active',
        ok: true
      }
    ];
  }, [health, socketConnected, detectionMatrix]);

  if (loading) {
    return (
      <div className="dash24-page">
        <div className="dash24-loading">
          <div className="dash24-spinner" />
          <h2>Loading command center...</h2>
          <p>Collecting policy, incident, alert, audit, and detection data.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="dash24-page">
      <section className="dash24-hero">
        <div>
          <span className="dash24-eyebrow">SecureWatch Command Center</span>
          <h2>Security Operations Overview</h2>
          <p>
            Welcome back, <strong>{userName}</strong>. Your current role is <strong>{role}</strong>.
            This dashboard summarizes protection mode, incident response, alert triage,
            audit activity, active users, and detection health.
          </p>
        </div>

        <div className="dash24-hero-actions">
          <button type="button" onClick={() => loadDashboard()}>
            {refreshing ? 'Refreshing...' : 'Refresh Dashboard'}
          </button>

          {lastUpdated ? (
            <small>Updated {lastUpdated.toLocaleTimeString('en-GB')}</small>
          ) : null}
        </div>
      </section>

      {error ? <div className="dash24-error">{error}</div> : null}

      <section className="dash24-command-grid">
        <StatusCard
          icon="🛡️"
          label="Backend Status"
          value={getHealthStatus(health)}
          subtext={socketConnected ? 'Live feed connected' : 'Live feed offline'}
          tone={getHealthStatus(health) === 'Online' ? 'green' : 'orange'}
        />

        <StatusCard
          icon="⚙️"
          label="Protection Mode"
          value={policySummary?.protectionMode || (restricted.policy ? 'Restricted' : 'Unknown')}
          subtext={
            policySummary
              ? `${countActiveModules(policySummary)} active modules`
              : 'Admin-only policy summary'
          }
          tone="cyan"
        />

        <StatusCard
          icon="📄"
          label="Open Incidents"
          value={restricted.workflows ? 'Restricted' : formatNumber(commandStats.openIncidents)}
          subtext={
            restricted.workflows
              ? 'Requires analyst access'
              : `${formatNumber(commandStats.investigatingIncidents)} under investigation`
          }
          tone={commandStats.openIncidents > 0 ? 'orange' : 'green'}
        />

        <StatusCard
          icon="🔔"
          label="Open Alerts"
          value={restricted.workflows ? 'Restricted' : formatNumber(commandStats.openAlerts)}
          subtext={
            restricted.workflows
              ? 'Requires analyst access'
              : `${formatNumber(commandStats.acknowledgedAlerts)} acknowledged`
          }
          tone={commandStats.openAlerts > 0 ? 'orange' : 'green'}
        />
      </section>

      <section className="dash24-mini-grid">
        <MiniStat label="Total Incidents" value={formatNumber(commandStats.totalAttacks)} subtext="detected security events" tone="cyan" />
        <MiniStat label="Blocked Requests" value={formatNumber(commandStats.blocked)} subtext="stopped by response policy" tone="green" />
        <MiniStat label="High Risk" value={formatNumber(commandStats.highRisk)} subtext="critical or high severity" tone="red" />
        <MiniStat label="Allowed / Logged" value={formatNumber(commandStats.allowed)} subtext="monitored requests" tone="purple" />
        <MiniStat
          label="Active Users"
          value={restricted.users ? 'Restricted' : formatNumber(commandStats.activeUsers)}
          subtext={restricted.users ? 'admin only' : `${formatNumber(commandStats.totalUsers)} total accounts`}
          tone="orange"
        />
      </section>

      <div className="dash24-main-layout">
        <section className="dash24-left-column">
          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Response Workload"
              title="Operational Queue"
              description="Current workload across incident response and alert triage."
            />

            {restricted.workflows ? (
              <RestrictedCard
                title="Workflow statistics are restricted"
                description="Incident and alert workflow statistics require analyst or admin access."
              />
            ) : (
              <div className="dash24-workload-grid">
                <div className="dash24-workload-card">
                  <div>
                    <span>Incidents</span>
                    <strong>{formatNumber(incidentWorkflowStats?.totalTracked || 0)}</strong>
                  </div>

                  <ProgressBar label="Open" value={incidentWorkflowStats?.open || 0} max={Math.max(incidentWorkflowStats?.totalTracked || 1, 1)} tone="orange" />
                  <ProgressBar label="Investigating" value={incidentWorkflowStats?.investigating || 0} max={Math.max(incidentWorkflowStats?.totalTracked || 1, 1)} tone="purple" />
                  <ProgressBar label="Resolved" value={incidentWorkflowStats?.resolved || 0} max={Math.max(incidentWorkflowStats?.totalTracked || 1, 1)} tone="green" />
                  <ProgressBar label="False Positive" value={incidentWorkflowStats?.false_positive || 0} max={Math.max(incidentWorkflowStats?.totalTracked || 1, 1)} tone="blue" />
                </div>

                <div className="dash24-workload-card">
                  <div>
                    <span>Alerts</span>
                    <strong>{formatNumber(alertWorkflowStats?.totalTracked || 0)}</strong>
                  </div>

                  <ProgressBar label="Open" value={alertWorkflowStats?.open || 0} max={Math.max(alertWorkflowStats?.totalTracked || 1, 1)} tone="orange" />
                  <ProgressBar label="Acknowledged" value={alertWorkflowStats?.acknowledged || 0} max={Math.max(alertWorkflowStats?.totalTracked || 1, 1)} tone="purple" />
                  <ProgressBar label="Resolved" value={alertWorkflowStats?.resolved || 0} max={Math.max(alertWorkflowStats?.totalTracked || 1, 1)} tone="green" />
                  <ProgressBar label="Ignored" value={alertWorkflowStats?.ignored || 0} max={Math.max(alertWorkflowStats?.totalTracked || 1, 1)} tone="gray" />
                </div>
              </div>
            )}
          </div>

          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Threat Intelligence"
              title="Attack Distribution"
              description="Most common attack categories currently stored in SecureWatch."
            />

            {attackDistribution.length > 0 ? (
              <div className="dash24-distribution-list">
                {attackDistribution.map(item => (
                  <ProgressBar
                    key={item.label}
                    label={item.label}
                    value={item.value}
                    max={maxAttackDistribution}
                    tone="cyan"
                  />
                ))}
              </div>
            ) : (
              <div className="dash24-empty">
                No attack distribution data available yet.
              </div>
            )}
          </div>

          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Recent Detections"
              title="Latest Security Events"
              description="Recent attack logs and monitored security events."
            />

            {recentLogs.length > 0 ? (
              <div className="dash24-event-list">
                {recentLogs.map((log, index) => (
                  <div key={log._id || log.id || log.requestId || index} className="dash24-event-row">
                    <div className={`dash24-severity-dot severity-${getRecentLogSeverity(log)}`} />

                    <div>
                      <strong>{getRecentLogTitle(log)}</strong>
                      <p>{getRecentLogIp(log)} → {getRecentLogEndpoint(log)}</p>
                    </div>

                    <span>{formatDate(getRecentLogTimestamp(log))}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="dash24-empty">
                No recent security events loaded.
              </div>
            )}
          </div>
        </section>

        <aside className="dash24-right-column">
          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Protection"
              title="Policy Summary"
              description="Active protection settings and enabled modules."
            />

            {restricted.policy ? (
              <RestrictedCard
                title="Policy summary is restricted"
                description="Only administrators can view and modify the active security policy."
              />
            ) : policySummary ? (
              <>
                <div className="dash24-policy-grid">
                  <div>
                    <span>Mode</span>
                    <strong>{toInlineText(policySummary.protectionMode)}</strong>
                  </div>

                  <div>
                    <span>Request Block</span>
                    <strong>{formatNumber(policySummary.blockRequestScore)}</strong>
                  </div>

                  <div>
                    <span>IP Block</span>
                    <strong>{formatNumber(policySummary.blockIpScore)}</strong>
                  </div>

                  <div>
                    <span>Alert Threshold</span>
                    <strong>{toInlineText(policySummary.alertThreshold)}</strong>
                  </div>
                </div>

                <div className="dash24-module-list">
                  {moduleRows.map(module => (
                    <div key={module.label} className="dash24-module-row">
                      <span>{module.label}</span>
                      <strong className={module.enabled ? 'enabled' : 'disabled'}>
                        {module.enabled ? 'Enabled' : 'Disabled'}
                      </strong>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="dash24-empty">
                No policy summary available.
              </div>
            )}
          </div>

          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Diagnostics"
              title="System Modules"
              description="Runtime status of SecureWatch components."
            />

            <div className="dash24-module-list">
              {systemModules.map(module => (
                <div key={module.label} className="dash24-module-row">
                  <span>{module.label}</span>
                  <strong className={module.ok ? 'enabled' : 'disabled'}>
                    {toInlineText(module.value)}
                  </strong>
                </div>
              ))}
            </div>
          </div>

          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Administration"
              title="Recent Audit Actions"
              description="Latest administrator and analyst activity."
            />

            {restricted.audit ? (
              <RestrictedCard
                title="Audit trail is restricted"
                description="Only administrators can view administrative audit records."
              />
            ) : auditEvents.length > 0 ? (
              <div className="dash24-audit-list">
                {auditEvents.slice(0, 6).map(event => (
                  <div key={event.id} className="dash24-audit-row">
                    <span className={`dash24-audit-badge severity-${getSeverityClass(event.severity)}`}>
                      {toInlineText(event.severity)}
                    </span>

                    <div>
                      <strong>{toInlineText(event.action)}</strong>
                      <p>{toInlineText(event.actor)} · {formatDate(event.timestamp)}</p>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="dash24-empty">
                No audit events found.
              </div>
            )}
          </div>

          <div className="dash24-panel">
            <SectionHeader
              eyebrow="Access"
              title="User Access"
              description="Configured SecureWatch user accounts."
            />

            {restricted.users ? (
              <RestrictedCard
                title="User list is restricted"
                description="Only administrators can view user management data."
              />
            ) : users.length > 0 ? (
              <div className="dash24-user-list">
                {users.slice(0, 6).map(user => (
                  <div key={user.username} className="dash24-user-row">
                    <div>
                      <strong>{toInlineText(user.username)}</strong>
                      <p>{toInlineText(user.name)}</p>
                    </div>

                    <span className={user.isActive ? 'active' : 'disabled'}>
                      {toInlineText(user.role)}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="dash24-empty">
                No users loaded.
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}

export default Dashboard;