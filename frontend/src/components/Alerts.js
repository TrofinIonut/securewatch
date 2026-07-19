import React, { useEffect, useMemo, useState } from 'react';

import api, { apiClient } from '../services/api';
import { socket } from '../services/socket';

import './Alerts.css';

const ALERT_STATUS_OPTIONS = [
  {
    value: 'open',
    label: 'Open'
  },
  {
    value: 'acknowledged',
    label: 'Acknowledged'
  },
  {
    value: 'resolved',
    label: 'Resolved'
  },
  {
    value: 'ignored',
    label: 'Ignored'
  }
];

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

function toBlockText(value, fallback = 'No data stored.') {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }

  if (isObject(value)) {
    try {
      return JSON.stringify(value, null, 2);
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

function safeArray(value) {
  if (!value) {
    return [];
  }

  if (Array.isArray(value)) {
    return value;
  }

  return [value];
}

function extractAlerts(payload) {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (Array.isArray(payload?.data)) {
    return payload.data;
  }

  if (Array.isArray(payload?.alerts)) {
    return payload.alerts;
  }

  if (Array.isArray(payload?.items)) {
    return payload.items;
  }

  if (Array.isArray(payload?.results)) {
    return payload.results;
  }

  return [];
}

function getAlertId(alert) {
  return String(
    alert?._id ||
    alert?.id ||
    alert?.alertId ||
    alert?.requestId ||
    ''
  );
}

function getSeverity(alert) {
  return String(alert?.severity || alert?.level || 'medium').toLowerCase();
}

function getType(alert) {
  return toInlineText(
    alert?.type ||
    alert?.alertType ||
    alert?.attackType ||
    alert?.category ||
    'Security Alert'
  );
}

function getMessage(alert) {
  return toInlineText(
    alert?.message ||
    alert?.title ||
    alert?.description ||
    alert?.reason ||
    'Security event requires attention.'
  );
}

function getSourceIp(alert) {
  return toInlineText(
    alert?.ip ||
    alert?.ipAddress ||
    alert?.sourceIp ||
    alert?.clientIp ||
    alert?.metadata?.ip ||
    'unknown'
  );
}

function getEndpoint(alert) {
  return toInlineText(
    alert?.endpoint ||
    alert?.path ||
    alert?.url ||
    alert?.metadata?.endpoint ||
    alert?.metadata?.url ||
    'unknown'
  );
}

function getTimestamp(alert) {
  return alert?.timestamp ||
    alert?.createdAt ||
    alert?.time ||
    alert?.detectedAt ||
    null;
}

function normalizeAlert(alert) {
  return {
    ...alert,
    _displayId: getAlertId(alert),
    _displaySeverity: getSeverity(alert),
    _displayType: getType(alert),
    _displayMessage: getMessage(alert),
    _displayIp: getSourceIp(alert),
    _displayEndpoint: getEndpoint(alert),
    _displayTimestamp: getTimestamp(alert)
  };
}

function getStatusLabel(status) {
  const match = ALERT_STATUS_OPTIONS.find(item => item.value === status);

  return match?.label || 'Open';
}

function getStatusClass(status) {
  return String(status || 'open').replace(/_/g, '-');
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`alerts21-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Pill({ children, className = '' }) {
  return (
    <span className={`alerts21-pill ${className}`}>
      {children}
    </span>
  );
}

function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [workflowMap, setWorkflowMap] = useState({});
  const [selectedId, setSelectedId] = useState('');
  const [noteText, setNoteText] = useState('');

  const [filters, setFilters] = useState({
    search: '',
    severity: 'all',
    workflowStatus: 'all'
  });

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const [manualAlert, setManualAlert] = useState({
    type: 'manual_review',
    severity: 'medium',
    message: '',
    ip: '',
    endpoint: ''
  });

  const [loading, setLoading] = useState(true);
  const [savingWorkflow, setSavingWorkflow] = useState(false);
  const [sendingManual, setSendingManual] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const selectedAlert = useMemo(() => {
    return alerts.find(alert => alert._displayId === selectedId) || null;
  }, [alerts, selectedId]);

  const selectedWorkflow = selectedId
    ? workflowMap[selectedId] || { status: 'open', analystNotes: [] }
    : null;

  const loadWorkflowForAlerts = async (nextAlerts) => {
    const ids = nextAlerts
      .map(alert => alert._displayId)
      .filter(Boolean);

    if (ids.length === 0) {
      setWorkflowMap({});
      return;
    }

    try {
      const response = await apiClient.get('/alert-workflow/alerts', {
        params: {
          ids: ids.join(',')
        }
      });

      setWorkflowMap(response.data?.workflows || {});
    } catch (requestError) {
      console.error('Could not load alert workflows:', requestError);
      setWorkflowMap({});
    }
  };

  const loadAlerts = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setError('');

      let response;

      try {
        response = await api.security.getAlerts({
          limit: 250
        });
      } catch (apiError) {
        const fallback = await apiClient.get('/security/alerts', {
          params: {
            limit: 250
          }
        });

        response = fallback.data;
      }

      const normalized = extractAlerts(response)
        .map(normalizeAlert)
        .filter(alert => alert._displayId)
        .sort((a, b) => {
          const dateA = new Date(a._displayTimestamp || 0).getTime();
          const dateB = new Date(b._displayTimestamp || 0).getTime();
          return dateB - dateA;
        });

      setAlerts(normalized);

      if (!selectedId && normalized.length > 0) {
        setSelectedId(normalized[0]._displayId);
      }

      await loadWorkflowForAlerts(normalized);
    } catch (requestError) {
      console.error('Could not load alerts:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load alerts.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, []);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleNewAlert = () => {
      loadAlerts({ silent: true });
    };

    socket.on('new-alert', handleNewAlert);
    socket.on('attack-detected', handleNewAlert);

    return () => {
      socket.off('new-alert', handleNewAlert);
      socket.off('attack-detected', handleNewAlert);
    };
  }, []);

  const filteredAlerts = useMemo(() => {
    const search = filters.search.trim().toLowerCase();

    return alerts.filter(alert => {
      const workflow = workflowMap[alert._displayId] || { status: 'open' };
      const workflowStatus = workflow.status || 'open';

      if (filters.severity !== 'all' && alert._displaySeverity !== filters.severity) {
        return false;
      }

      if (filters.workflowStatus !== 'all' && workflowStatus !== filters.workflowStatus) {
        return false;
      }

      if (!search) {
        return true;
      }

      const haystack = [
        alert._displayId,
        alert._displayType,
        alert._displayMessage,
        alert._displayIp,
        alert._displayEndpoint,
        alert._displaySeverity,
        alert.metadata,
        alert.payload
      ]
        .map(item => toInlineText(item, ''))
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return haystack.includes(search);
    });
  }, [alerts, workflowMap, filters]);

  const stats = useMemo(() => {
    const total = alerts.length;
    let open = 0;
    let acknowledged = 0;
    let resolved = 0;
    let ignored = 0;
    let critical = 0;

    alerts.forEach(alert => {
      const status = workflowMap[alert._displayId]?.status || 'open';

      if (status === 'open') open += 1;
      if (status === 'acknowledged') acknowledged += 1;
      if (status === 'resolved') resolved += 1;
      if (status === 'ignored') ignored += 1;
      if (alert._displaySeverity === 'critical') critical += 1;
    });

    return {
      total,
      open,
      acknowledged,
      resolved,
      ignored,
      critical
    };
  }, [alerts, workflowMap]);

  const totalPages = Math.max(Math.ceil(filteredAlerts.length / pageSize), 1);

  useEffect(() => {
    setPage(1);
  }, [filters, pageSize]);

  useEffect(() => {
    if (page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages]);

  const visibleAlerts = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredAlerts.slice(start, start + pageSize);
  }, [filteredAlerts, page, pageSize]);

  const updateFilter = (key, value) => {
    setFilters(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const updateManualAlert = (key, value) => {
    setManualAlert(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const refreshSelectedWorkflow = (workflow) => {
    setWorkflowMap(prev => ({
      ...prev,
      [workflow.alertId]: workflow
    }));
  };

  const updateStatus = async (status) => {
    if (!selectedId) {
      return;
    }

    try {
      setSavingWorkflow(true);
      setError('');
      setMessage('');

      const noteByStatus = {
        acknowledged: 'Alert acknowledged by analyst.',
        resolved: 'Alert reviewed and marked as resolved.',
        ignored: 'Alert ignored by analyst.',
        open: 'Alert reopened.'
      };

      const response = await apiClient.put(`/alert-workflow/alerts/${encodeURIComponent(selectedId)}/status`, {
        status,
        note: noteByStatus[status] || ''
      });

      refreshSelectedWorkflow(response.data.workflow);
      setMessage(`Alert marked as ${getStatusLabel(status)}.`);
    } catch (requestError) {
      console.error('Could not update alert status:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not update alert status.'
      );
    } finally {
      setSavingWorkflow(false);
    }
  };

  const addNote = async () => {
    if (!selectedId || !noteText.trim()) {
      return;
    }

    try {
      setSavingWorkflow(true);
      setError('');
      setMessage('');

      const response = await apiClient.post(`/alert-workflow/alerts/${encodeURIComponent(selectedId)}/notes`, {
        note: noteText.trim()
      });

      refreshSelectedWorkflow(response.data.workflow);
      setNoteText('');
      setMessage('Alert note added.');
    } catch (requestError) {
      console.error('Could not add alert note:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not add alert note.'
      );
    } finally {
      setSavingWorkflow(false);
    }
  };

  const sendManualAlert = async (event) => {
    event.preventDefault();

    if (!manualAlert.message.trim()) {
      setError('Manual alert message is required.');
      return;
    }

    try {
      setSendingManual(true);
      setError('');
      setMessage('');

      await api.security.sendAlert({
        type: manualAlert.type || 'manual_review',
        severity: manualAlert.severity || 'medium',
        message: manualAlert.message.trim(),
        ip: manualAlert.ip.trim() || '127.0.0.1',
        endpoint: manualAlert.endpoint.trim() || '/manual-alert',
        source: 'manual'
      });

      setManualAlert({
        type: 'manual_review',
        severity: 'medium',
        message: '',
        ip: '',
        endpoint: ''
      });

      setMessage('Manual alert created.');
      await loadAlerts({ silent: true });
    } catch (requestError) {
      console.error('Could not send manual alert:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not create manual alert.'
      );
    } finally {
      setSendingManual(false);
    }
  };
  const copyAlertJson = async () => {
    if (!selectedAlert) {
      return;
    }

    const payload = {
      alert: selectedAlert,
      workflow: selectedWorkflow
    };

    try {
      await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
      setMessage('Alert JSON copied to clipboard.');
    } catch (clipboardError) {
      setError('Could not copy alert JSON.');
    }
  };

  const pageStart = filteredAlerts.length === 0 ? 0 : (page - 1) * pageSize + 1;
  const pageEnd = Math.min(page * pageSize, filteredAlerts.length);

  if (loading) {
    return (
      <div className="alerts21-page">
        <div className="alerts21-loading">
          <div className="alerts21-spinner" />
          <h2>Loading alerts...</h2>
          <p>Fetching security notifications and workflow state.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="alerts21-page">
      <section className="alerts21-hero">
        <div>
          <span className="alerts21-eyebrow">Security Notifications</span>
          <h2>Alert Workflow</h2>
          <p>
            Triage security alerts, acknowledge notifications, resolve reviewed
            events, and keep analyst notes for operational visibility.
          </p>
        </div>

        <div className="alerts21-hero-actions">
          <button type="button" className="alerts21-secondary-btn" onClick={() => loadAlerts()}>
            Refresh
          </button>

          <button type="button" className="alerts21-secondary-btn" onClick={copyAlertJson} disabled={!selectedAlert}>
            Copy Selected JSON
          </button>
        </div>
      </section>

      {message ? <div className="alerts21-message">{message}</div> : null}
      {error ? <div className="alerts21-error">{error}</div> : null}

      <section className="alerts21-stat-grid">
        <StatCard label="Total Alerts" value={stats.total} subtext="loaded notifications" tone="cyan" />
        <StatCard label="Open" value={stats.open} subtext="waiting for triage" tone="orange" />
        <StatCard label="Acknowledged" value={stats.acknowledged} subtext="seen by analyst" tone="purple" />
        <StatCard label="Resolved" value={stats.resolved} subtext="closed alerts" tone="green" />
        <StatCard label="Critical" value={stats.critical} subtext="critical severity" tone="red" />
      </section>

      <section className="alerts21-filters">
        <input
          value={filters.search}
          onChange={(event) => updateFilter('search', event.target.value)}
          placeholder="Search alert message, IP, endpoint, id..."
        />

        <select
          value={filters.workflowStatus}
          onChange={(event) => updateFilter('workflowStatus', event.target.value)}
        >
          <option value="all">All alert states</option>
          {ALERT_STATUS_OPTIONS.map(status => (
            <option key={status.value} value={status.value}>
              {status.label}
            </option>
          ))}
        </select>

        <select
          value={filters.severity}
          onChange={(event) => updateFilter('severity', event.target.value)}
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={pageSize}
          onChange={(event) => setPageSize(Number(event.target.value))}
        >
          <option value={8}>8 / page</option>
          <option value={10}>10 / page</option>
          <option value={15}>15 / page</option>
          <option value={20}>20 / page</option>
        </select>
      </section>

      <div className="alerts21-layout">
        <section className="alerts21-left-column">
          <section className="alerts21-panel">
            <div className="alerts21-panel-header">
              <div>
                <h3>Manual Alert</h3>
                <p>Create an operational alert for analyst review.</p>
              </div>
            </div>

            <form className="alerts21-manual-form" onSubmit={sendManualAlert}>
              <div className="alerts21-manual-grid">
                <label>
                  Type
                  <input
                    value={manualAlert.type}
                    onChange={(event) => updateManualAlert('type', event.target.value)}
                  />
                </label>

                <label>
                  Severity
                  <select
                    value={manualAlert.severity}
                    onChange={(event) => updateManualAlert('severity', event.target.value)}
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </label>

                <label>
                  Source IP
                  <input
                    value={manualAlert.ip}
                    onChange={(event) => updateManualAlert('ip', event.target.value)}
                    placeholder="optional"
                  />
                </label>

                <label>
                  Endpoint
                  <input
                    value={manualAlert.endpoint}
                    onChange={(event) => updateManualAlert('endpoint', event.target.value)}
                    placeholder="optional"
                  />
                </label>
              </div>

              <label>
                Message
                <textarea
                  value={manualAlert.message}
                  onChange={(event) => updateManualAlert('message', event.target.value)}
                  placeholder="Describe the alert..."
                  rows={3}
                />
              </label>

              <button type="submit" className="alerts21-primary-btn" disabled={sendingManual}>
                {sendingManual ? 'Creating...' : 'Create Alert'}
              </button>
            </form>
          </section>

          <section className="alerts21-panel">
            <div className="alerts21-panel-header">
              <div>
                <h3>Alert Queue</h3>
                <p>
                  Showing {pageStart}-{pageEnd} of {filteredAlerts.length} alerts
                </p>
              </div>
            </div>

            <div className="alerts21-table-wrap">
              <table className="alerts21-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>Message</th>
                    <th>Source</th>
                    <th>Endpoint</th>
                    <th>Time</th>
                  </tr>
                </thead>

                <tbody>
                  {visibleAlerts.map(alert => {
                    const workflow = workflowMap[alert._displayId] || { status: 'open' };
                    const selected = selectedId === alert._displayId;

                    return (
                      <tr
                        key={alert._displayId}
                        className={selected ? 'selected' : ''}
                        onClick={() => setSelectedId(alert._displayId)}
                      >
                        <td>
                          <Pill className={`status-${getStatusClass(workflow.status)}`}>
                            {getStatusLabel(workflow.status)}
                          </Pill>
                        </td>

                        <td>
                          <Pill className={`severity-${alert._displaySeverity}`}>
                            {toInlineText(alert._displaySeverity)}
                          </Pill>
                        </td>

                        <td>{toInlineText(alert._displayType)}</td>
                        <td className="alerts21-message-cell">{toInlineText(alert._displayMessage)}</td>
                        <td><strong>{toInlineText(alert._displayIp)}</strong></td>
                        <td className="alerts21-endpoint-cell">{toInlineText(alert._displayEndpoint)}</td>
                        <td>{formatDate(alert._displayTimestamp)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {visibleAlerts.length === 0 ? (
                <div className="alerts21-empty">
                  No alerts match the current filters.
                </div>
              ) : null}
            </div>

            <div className="alerts21-pagination">
              <span>
                Page <strong>{page}</strong> of <strong>{totalPages}</strong>
              </span>

              <div>
                <button type="button" onClick={() => setPage(1)} disabled={page === 1}>
                  First
                </button>

                <button type="button" onClick={() => setPage(prev => Math.max(prev - 1, 1))} disabled={page === 1}>
                  Previous
                </button>

                <button type="button" onClick={() => setPage(prev => Math.min(prev + 1, totalPages))} disabled={page === totalPages}>
                  Next
                </button>

                <button type="button" onClick={() => setPage(totalPages)} disabled={page === totalPages}>
                  Last
                </button>
              </div>
            </div>
          </section>
        </section>

        <aside className="alerts21-panel alerts21-detail-panel">
          {!selectedAlert ? (
            <div className="alerts21-empty">
              Select an alert to review details.
            </div>
          ) : (
            <>
              <div className="alerts21-detail-header">
                <div>
                  <span className="alerts21-eyebrow">Selected Alert</span>
                  <h3>{toInlineText(selectedAlert._displayType)}</h3>
                  <p>{toInlineText(selectedAlert._displayId)}</p>
                </div>

                <Pill className={`status-${getStatusClass(selectedWorkflow?.status)}`}>
                  {getStatusLabel(selectedWorkflow?.status)}
                </Pill>
              </div>

              <div className="alerts21-action-grid">
                <button type="button" onClick={() => updateStatus('open')} disabled={savingWorkflow}>
                  Reopen
                </button>

                <button type="button" onClick={() => updateStatus('acknowledged')} disabled={savingWorkflow}>
                  Acknowledge
                </button>

                <button type="button" onClick={() => updateStatus('resolved')} disabled={savingWorkflow}>
                  Resolve
                </button>

                <button type="button" onClick={() => updateStatus('ignored')} disabled={savingWorkflow}>
                  Ignore
                </button>
              </div>

              <div className="alerts21-detail-grid">
                <div>
                  <span>Severity</span>
                  <strong>{toInlineText(selectedAlert._displaySeverity)}</strong>
                </div>

                <div>
                  <span>Source IP</span>
                  <strong>{toInlineText(selectedAlert._displayIp)}</strong>
                </div>

                <div>
                  <span>Endpoint</span>
                  <strong>{toInlineText(selectedAlert._displayEndpoint)}</strong>
                </div>

                <div>
                  <span>Created</span>
                  <strong>{formatDate(selectedAlert._displayTimestamp)}</strong>
                </div>
              </div>

              <div className="alerts21-section">
                <h4>Message</h4>
                <p>{toInlineText(selectedAlert._displayMessage)}</p>
              </div>

              <div className="alerts21-section">
                <h4>Evidence / Metadata</h4>
                <pre>
                  {toBlockText({
                    metadata: selectedAlert.metadata || {},
                    payload: selectedAlert.payload || selectedAlert.request || {},
                    relatedIncidentId: selectedAlert.relatedIncidentId || selectedAlert.incidentId || null,
                    raw: selectedAlert
                  })}
                </pre>
              </div>

              <div className="alerts21-section">
                <h4>Tags / Detection Sources</h4>

                {safeArray(selectedAlert.tags || selectedAlert.detectionSources).length > 0 ? (
                  <ul>
                    {safeArray(selectedAlert.tags || selectedAlert.detectionSources).map((item, index) => (
                      <li key={`${toInlineText(item)}-${index}`}>{toInlineText(item)}</li>
                    ))}
                  </ul>
                ) : (
                  <p>No tags or detection sources stored.</p>
                )}
              </div>

              <div className="alerts21-section">
                <h4>Analyst Note</h4>

                <textarea
                  value={noteText}
                  onChange={(event) => setNoteText(event.target.value)}
                  placeholder="Write what was acknowledged, escalated, resolved, or ignored..."
                  rows={4}
                />

                <button
                  type="button"
                  className="alerts21-primary-btn"
                  onClick={addNote}
                  disabled={savingWorkflow || !noteText.trim()}
                >
                  {savingWorkflow ? 'Saving...' : 'Add Note'}
                </button>
              </div>

              <div className="alerts21-section">
                <h4>Note History</h4>

                {selectedWorkflow?.analystNotes?.length > 0 ? (
                  <div className="alerts21-notes">
                    {selectedWorkflow.analystNotes.map(note => (
                      <div key={note.id} className="alerts21-note">
                        <p>{toInlineText(note.text)}</p>
                        <span>
                          {toInlineText(note.createdBy)} Â· {formatDate(note.createdAt)}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p>No analyst notes yet.</p>
                )}
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}

export default Alerts;

