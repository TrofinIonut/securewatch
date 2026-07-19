import React, { useEffect, useMemo, useState } from 'react';

import { apiClient } from '../services/api';

import './AuditTrail.css';

const AUDIT_EVENTS_PER_PAGE = 10;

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

function toBlockText(value, fallback = 'No metadata stored.') {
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

function getSeverityClass(severity) {
  return String(severity || 'info').toLowerCase();
}

function extractEvents(payload) {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (Array.isArray(payload?.events)) {
    return payload.events;
  }

  if (Array.isArray(payload?.data)) {
    return payload.data;
  }

  return [];
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`audit22-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Pill({ children, className = '' }) {
  return (
    <span className={`audit22-pill ${className}`}>
      {children}
    </span>
  );
}

function AuditTrail() {
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState(null);
  const [selectedId, setSelectedId] = useState('');
  const [auditPage, setAuditPage] = useState(1);

  const [filters, setFilters] = useState({
    search: '',
    type: 'all',
    severity: 'all'
  });

  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const selectedEvent = useMemo(() => {
    return events.find(event => event.id === selectedId) || null;
  }, [events, selectedId]);

  const loadAuditTrail = async () => {
    try {
      setLoading(true);
      setError('');

      const [eventsResponse, statsResponse] = await Promise.all([
        apiClient.get('/audit', {
          params: {
            limit: 500
          }
        }),
        apiClient.get('/audit/stats')
      ]);

      const loadedEvents = extractEvents(eventsResponse.data);

      setEvents(loadedEvents);
      setStats(statsResponse.data?.stats || null);

      if (!selectedId && loadedEvents.length > 0) {
        setSelectedId(loadedEvents[0].id);
      }
    } catch (requestError) {
      console.error('Could not load audit trail:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load audit trail.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAuditTrail();
  }, []);

  const eventTypes = useMemo(() => {
    const types = new Set();

    events.forEach(event => {
      if (event.type) {
        types.add(event.type);
      }
    });

    return Array.from(types).sort();
  }, [events]);

  const filteredEvents = useMemo(() => {
    const search = filters.search.trim().toLowerCase();

    return events.filter(event => {
      if (filters.type !== 'all' && event.type !== filters.type) {
        return false;
      }

      if (filters.severity !== 'all' && event.severity !== filters.severity) {
        return false;
      }

      if (!search) {
        return true;
      }

      const haystack = JSON.stringify(event).toLowerCase();

      return haystack.includes(search);
    });
  }, [events, filters]);

  const auditPageCount = Math.max(
    1,
    Math.ceil(filteredEvents.length / AUDIT_EVENTS_PER_PAGE)
  );

  const safeAuditPage = Math.min(
    Math.max(auditPage, 1),
    auditPageCount
  );

  const auditStartIndex = (safeAuditPage - 1) * AUDIT_EVENTS_PER_PAGE;
  const auditEndIndex = Math.min(
    auditStartIndex + AUDIT_EVENTS_PER_PAGE,
    filteredEvents.length
  );

  const visibleAuditEvents = useMemo(() => {
    return filteredEvents.slice(auditStartIndex, auditEndIndex);
  }, [filteredEvents, auditStartIndex, auditEndIndex]);

  useEffect(() => {
    setAuditPage(1);
  }, [filters]);

  useEffect(() => {
    if (auditPage > auditPageCount) {
      setAuditPage(auditPageCount);
    }
  }, [auditPage, auditPageCount]);

  const localStats = useMemo(() => {
    const result = {
      total: events.length,
      recent24h: stats?.recent24h || 0,
      warnings: 0,
      critical: 0,
      auth: 0
    };

    events.forEach(event => {
      if (event.severity === 'warning') {
        result.warnings += 1;
      }

      if (event.severity === 'critical') {
        result.critical += 1;
      }

      if (event.type === 'auth') {
        result.auth += 1;
      }
    });

    return result;
  }, [events, stats]);

  const updateFilter = (key, value) => {
    setFilters(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const goToPreviousPage = () => {
    setAuditPage(page => Math.max(1, page - 1));
  };

  const goToNextPage = () => {
    setAuditPage(page => Math.min(auditPageCount, page + 1));
  };

  const createManualAuditNote = async () => {
    const text = window.prompt('Audit note message');

    if (!text || !text.trim()) {
      return;
    }

    try {
      setError('');
      setMessage('');

      await apiClient.post('/audit/manual', {
        message: text.trim(),
        severity: 'info',
        metadata: {
          source: 'AuditTrail page'
        }
      });

      setMessage('Manual audit note recorded.');
      await loadAuditTrail();
    } catch (requestError) {
      console.error('Could not create audit note:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not create audit note.'
      );
    }
  };

  const copySelectedEvent = async () => {
    if (!selectedEvent) {
      return;
    }

    try {
      await navigator.clipboard.writeText(JSON.stringify(selectedEvent, null, 2));
      setMessage('Audit event copied to clipboard.');
    } catch (clipboardError) {
      setError('Could not copy audit event.');
    }
  };

  if (loading) {
    return (
      <div className="audit22-page">
        <div className="audit22-loading">
          <div className="audit22-spinner" />
          <h2>Loading audit trail...</h2>
          <p>Fetching administrator and analyst activity.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="audit22-page">
      <section className="audit22-hero">
        <div>
          <span className="audit22-eyebrow">Administrative Visibility</span>
          <h2>Audit Trail</h2>
          <p>
            Review security console activity, login attempts, policy changes,
            incident workflow updates, alert workflow changes, and analyst notes.
          </p>
        </div>

        <div className="audit22-hero-actions">
          <button type="button" className="audit22-secondary-btn" onClick={loadAuditTrail}>
            Refresh
          </button>

          <button type="button" className="audit22-secondary-btn" onClick={createManualAuditNote}>
            Add Audit Note
          </button>

          <button type="button" className="audit22-secondary-btn" onClick={copySelectedEvent} disabled={!selectedEvent}>
            Copy Selected JSON
          </button>
        </div>
      </section>

      {message ? <div className="audit22-message">{message}</div> : null}
      {error ? <div className="audit22-error">{error}</div> : null}

      <section className="audit22-stat-grid">
        <StatCard label="Total Events" value={localStats.total} subtext="stored audit records" tone="cyan" />
        <StatCard label="Last 24h" value={localStats.recent24h} subtext="recent activity" tone="green" />
        <StatCard label="Warnings" value={localStats.warnings} subtext="failed or risky actions" tone="orange" />
        <StatCard label="Critical" value={localStats.critical} subtext="critical audit severity" tone="red" />
        <StatCard label="Auth Events" value={localStats.auth} subtext="login/logout activity" tone="purple" />
      </section>

      <section className="audit22-filters">
        <input
          value={filters.search}
          onChange={(event) => updateFilter('search', event.target.value)}
          placeholder="Search actor, action, entity, IP, metadata..."
        />

        <select
          value={filters.type}
          onChange={(event) => updateFilter('type', event.target.value)}
        >
          <option value="all">All types</option>
          {eventTypes.map(type => (
            <option key={type} value={type}>
              {type}
            </option>
          ))}
        </select>

        <select
          value={filters.severity}
          onChange={(event) => updateFilter('severity', event.target.value)}
        >
          <option value="all">All severities</option>
          <option value="info">Info</option>
          <option value="success">Success</option>
          <option value="warning">Warning</option>
          <option value="critical">Critical</option>
        </select>
      </section>

      <div className="audit22-layout">
        <section className="audit22-panel">
          <div className="audit22-panel-header">
            <div>
              <h3>Activity Records</h3>
              <p>
                {filteredEvents.length === 0
                  ? 'No visible audit events'
                  : `Showing ${auditStartIndex + 1}-${auditEndIndex} of ${filteredEvents.length} audit events`}
              </p>
            </div>
          </div>

          <div className="audit22-table-wrap">
            <table className="audit22-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Type</th>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Entity</th>
                  <th>Message</th>
                </tr>
              </thead>

              <tbody>
                {visibleAuditEvents.map(event => {
                  const selected = selectedId === event.id;

                  return (
                    <tr
                      key={event.id}
                      className={selected ? 'selected' : ''}
                      onClick={() => setSelectedId(event.id)}
                    >
                      <td title={formatDate(event.timestamp)}>{formatDate(event.timestamp)}</td>

                      <td>
                        <Pill className={`severity-${getSeverityClass(event.severity)}`}>
                          {toInlineText(event.severity)}
                        </Pill>
                      </td>

                      <td title={toInlineText(event.type)}>{toInlineText(event.type)}</td>
                      <td title={toInlineText(event.action)}>{toInlineText(event.action)}</td>
                      <td title={toInlineText(event.actor)}><strong>{toInlineText(event.actor)}</strong></td>
                      <td title={`${toInlineText(event.entityType)} / ${toInlineText(event.entityId)}`}>
                        {toInlineText(event.entityType)} / {toInlineText(event.entityId)}
                      </td>
                      <td className="audit22-message-cell" title={toInlineText(event.message)}>
                        {toInlineText(event.message)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {filteredEvents.length === 0 ? (
              <div className="audit22-empty">
                No audit events match the current filters.
              </div>
            ) : null}
          </div>

          {filteredEvents.length > AUDIT_EVENTS_PER_PAGE ? (
            <div className="audit22-pagination">
              <div className="audit22-pagination-info">
                Showing <strong>{auditStartIndex + 1}</strong>-<strong>{auditEndIndex}</strong> of <strong>{filteredEvents.length}</strong>
              </div>

              <div className="audit22-pagination-actions">
                <button
                  type="button"
                  disabled={safeAuditPage <= 1}
                  onClick={() => setAuditPage(1)}
                >
                  First
                </button>

                <button
                  type="button"
                  disabled={safeAuditPage <= 1}
                  onClick={goToPreviousPage}
                >
                  Previous
                </button>

                <span>Page {safeAuditPage} / {auditPageCount}</span>

                <button
                  type="button"
                  disabled={safeAuditPage >= auditPageCount}
                  onClick={goToNextPage}
                >
                  Next
                </button>

                <button
                  type="button"
                  disabled={safeAuditPage >= auditPageCount}
                  onClick={() => setAuditPage(auditPageCount)}
                >
                  Last
                </button>
              </div>
            </div>
          ) : null}
        </section>

        <aside className="audit22-panel audit22-detail-panel">
          {!selectedEvent ? (
            <div className="audit22-empty">
              Select an audit event to review details.
            </div>
          ) : (
            <>
              <div className="audit22-detail-header">
                <div>
                  <span className="audit22-eyebrow">Selected Event</span>
                  <h3>{toInlineText(selectedEvent.action)}</h3>
                  <p>{toInlineText(selectedEvent.id)}</p>
                </div>

                <Pill className={`severity-${getSeverityClass(selectedEvent.severity)}`}>
                  {toInlineText(selectedEvent.severity)}
                </Pill>
              </div>

              <div className="audit22-detail-grid">
                <div>
                  <span>Actor</span>
                  <strong>{toInlineText(selectedEvent.actor)}</strong>
                </div>

                <div>
                  <span>Type</span>
                  <strong>{toInlineText(selectedEvent.type)}</strong>
                </div>

                <div>
                  <span>Entity</span>
                  <strong>{toInlineText(selectedEvent.entityType)} / {toInlineText(selectedEvent.entityId)}</strong>
                </div>

                <div>
                  <span>IP</span>
                  <strong>{toInlineText(selectedEvent.ip)}</strong>
                </div>

                <div>
                  <span>Request ID</span>
                  <strong>{toInlineText(selectedEvent.requestId)}</strong>
                </div>

                <div>
                  <span>Timestamp</span>
                  <strong>{formatDate(selectedEvent.timestamp)}</strong>
                </div>
              </div>

              <div className="audit22-section">
                <h4>Message</h4>
                <p>{toInlineText(selectedEvent.message)}</p>
              </div>

              <div className="audit22-section">
                <h4>Metadata</h4>
                <pre>{toBlockText(selectedEvent.metadata)}</pre>
              </div>

              <div className="audit22-section">
                <h4>Full Event JSON</h4>
                <pre>{toBlockText(selectedEvent)}</pre>
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}

export default AuditTrail;