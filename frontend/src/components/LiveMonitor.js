import React, { useEffect, useMemo, useRef, useState } from 'react';

import api from '../services/api';
import { socket } from '../services/socket';

import './LiveMonitor.css';

const MAX_EVENTS = 120;
const LIVE_EVENTS_PER_PAGE = 10;

function formatDate(value) {
  if (!value) {
    return 'N/A';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      day: '2-digit',
      month: 'short'
    }).format(new Date(value));
  } catch (error) {
    return value;
  }
}

function cleanAttackName(name) {
  const value = String(name || 'Unknown');

  if (
    value.includes(' in Request') ||
    value.split(',').length >= 3 ||
    value.length > 58
  ) {
    return 'Multiple Attack Vectors';
  }

  if (value === 'ML Suspicious Request') {
    return 'ML Suspicious';
  }

  return value;
}

function getSeverityClass(severity) {
  const normalized = String(severity || 'medium').toLowerCase();

  if (normalized === 'critical') return 'critical';
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  if (normalized === 'low') return 'low';

  return 'medium';
}

function getActionClass(action) {
  const normalized = String(action || '').toLowerCase();

  if (normalized.includes('block')) return 'blocked';
  if (normalized.includes('alert')) return 'alert';
  if (normalized.includes('allow')) return 'allowed';
  if (normalized.includes('log')) return 'logged';

  return 'unknown';
}

function getEventLog(event) {
  return event?.log || event?.attackLog || event?.attack || event || null;
}

function getBlockedIP(event) {
  return event?.blockedIP || event?.ip || event?.blocked || event || null;
}

function getAlert(event) {
  return event?.alert || event || null;
}

function makeEvent(type, payload) {
  const timestamp = new Date().toISOString();

  if (type === 'attack') {
    const log = getEventLog(payload);

    return {
      id: log?._id || log?.requestId || `attack-${Date.now()}-${Math.random()}`,
      type,
      title: cleanAttackName(log?.attackType),
      subtitle: `${log?.method || 'GET'} ${log?.endpoint || 'unknown endpoint'}`,
      ip: log?.ip || 'N/A',
      severity: log?.severity || 'medium',
      action: log?.effectiveAction || log?.actionTaken || (log?.blocked ? 'blocked' : 'log_only'),
      score: log?.score || 0,
      timestamp: log?.timestamp || timestamp,
      payload: log
    };
  }

  if (type === 'blocked-ip') {
    const blockedIP = getBlockedIP(payload);

    return {
      id: blockedIP?._id || blockedIP?.ip || `blocked-${Date.now()}-${Math.random()}`,
      type,
      title: 'IP Blocked',
      subtitle: blockedIP?.reason || 'Source was added to the block list.',
      ip: blockedIP?.ip || String(blockedIP || 'N/A'),
      severity: blockedIP?.severity || 'high',
      action: 'block_ip',
      score: 0,
      timestamp: blockedIP?.lastBlockedAt || blockedIP?.timestamp || timestamp,
      payload: blockedIP
    };
  }

  if (type === 'alert') {
    const alert = getAlert(payload);

    return {
      id: alert?._id || `alert-${Date.now()}-${Math.random()}`,
      type,
      title: alert?.type || 'Security Alert',
      subtitle: alert?.message || 'New alert received.',
      ip: alert?.ip || 'N/A',
      severity: alert?.severity || 'medium',
      action: 'alert',
      score: 0,
      timestamp: alert?.timestamp || timestamp,
      payload: alert
    };
  }

  if (type === 'system') {
    return {
      id: `system-${Date.now()}-${Math.random()}`,
      type,
      title: 'System Status',
      subtitle: payload?.message || payload?.status || 'System status update received.',
      ip: 'system',
      severity: 'low',
      action: 'system',
      score: 0,
      timestamp,
      payload
    };
  }

  return {
    id: `event-${Date.now()}-${Math.random()}`,
    type: 'unknown',
    title: 'Unknown Event',
    subtitle: 'Unknown event received.',
    ip: 'N/A',
    severity: 'medium',
    action: 'unknown',
    score: 0,
    timestamp,
    payload
  };
}

function logToEvent(log) {
  return makeEvent('attack', log);
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`live10-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function EventTypeBadge({ type }) {
  const labelMap = {
    attack: 'Attack',
    'blocked-ip': 'Blocked IP',
    alert: 'Alert',
    system: 'System',
    unknown: 'Unknown'
  };

  return (
    <span className={`live10-type-badge ${type}`}>
      {labelMap[type] || type}
    </span>
  );
}

function LiveEventRow({ event, selected, onClick }) {
  const severityClass = getSeverityClass(event.severity);
  const actionClass = getActionClass(event.action);

  return (
    <button
      type="button"
      className={`live10-event-row ${selected ? 'selected' : ''}`}
      onClick={onClick}
    >
      <div className="live10-event-left">
        <span className={`live10-severity-dot ${severityClass}`} />

        <div>
          <div className="live10-event-title">
            <strong>{event.title}</strong>
            <EventTypeBadge type={event.type} />
          </div>

          <p>{event.subtitle}</p>
        </div>
      </div>

      <div className="live10-event-ip">
        <span>IP</span>
        <strong>{event.ip}</strong>
      </div>

      <div>
        <span className={`live10-action ${actionClass}`}>
          {event.action}
        </span>
      </div>

      <div className="live10-event-score">
        <strong>{event.score}</strong>
        <span>score</span>
      </div>

      <div className="live10-event-time">
        {formatDate(event.timestamp)}
      </div>
    </button>
  );
}

function DetailPanel({ event }) {
  if (!event) {
    return (
      <div className="live10-detail-empty">
        <h3>Select an event</h3>
        <p>Click a live event to inspect the raw payload, matched rules, evidence, and risk reasoning.</p>
      </div>
    );
  }

  const payload = event.payload || {};
  const matchedRules = payload.matchedRules || [];
  const evidence = payload.evidence || [];
  const riskReasons = payload.riskReasons || [];
  const mlFeatures = payload.mlFeatures || {};

  return (
    <div className="live10-detail">
      <div className="live10-detail-header">
        <div>
          <span className="live10-eyebrow">Selected Event</span>
          <h3>{event.title}</h3>
          <p>{event.subtitle}</p>
        </div>

        <div className={`live10-detail-severity ${getSeverityClass(event.severity)}`}>
          {event.severity}
        </div>
      </div>

      <div className="live10-detail-grid">
        <div>
          <span>Source IP</span>
          <strong>{event.ip}</strong>
        </div>

        <div>
          <span>Action</span>
          <strong>{event.action}</strong>
        </div>

        <div>
          <span>Score</span>
          <strong>{event.score}</strong>
        </div>

        <div>
          <span>Time</span>
          <strong>{formatDate(event.timestamp)}</strong>
        </div>
      </div>

      {payload.recommendation && (
        <section className="live10-detail-section">
          <h4>Recommendation</h4>
          <p>{payload.recommendation}</p>
        </section>
      )}

      <section className="live10-detail-section">
        <h4>Matched Rules</h4>

        {matchedRules.length === 0 ? (
          <div className="live10-empty-small">No matched rules stored.</div>
        ) : (
          <div className="live10-rule-list">
            {matchedRules.map((rule, index) => (
              <div className="live10-rule-card" key={`${rule.id}-${index}`}>
                <strong>{rule.id}</strong>
                <span>{rule.attackType}</span>
                <p>{rule.description}</p>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="live10-detail-section">
        <h4>Evidence</h4>

        {evidence.length === 0 ? (
          <div className="live10-empty-small">No evidence entries stored.</div>
        ) : (
          <div className="live10-evidence-list">
            {evidence.slice(0, 6).map((item, index) => (
              <div className="live10-evidence-card" key={`${item.ruleId || index}-${index}`}>
                <div>
                  <strong>{item.ruleId || item.findingId || `Evidence ${index + 1}`}</strong>
                  <span>{item.location || item.source || 'unknown'}</span>
                </div>

                <code>{item.matchedPreview || item.value || item.decodedFrom || 'No preview'}</code>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="live10-detail-section">
        <h4>Risk Reasons</h4>

        {riskReasons.length === 0 ? (
          <div className="live10-empty-small">No risk reasoning stored.</div>
        ) : (
          <ul className="live10-reason-list">
            {riskReasons.map((reason, index) => (
              <li key={`${reason}-${index}`}>{reason}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="live10-detail-section">
        <h4>ML Features</h4>

        {Object.keys(mlFeatures).length === 0 ? (
          <div className="live10-empty-small">No ML features stored.</div>
        ) : (
          <div className="live10-feature-grid">
            {Object.entries(mlFeatures).map(([feature, value]) => (
              <div
                key={feature}
                className={`live10-feature ${Number(value) ? 'active' : ''}`}
              >
                <span>{feature}</span>
                <strong>{String(value)}</strong>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="live10-detail-section">
        <h4>Raw Event Payload</h4>
        <pre>{JSON.stringify(payload, null, 2)}</pre>
      </section>
    </div>
  );
}

function LiveMonitor() {
  const [events, setEvents] = useState([]);
  const [selectedEventId, setSelectedEventId] = useState('');
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState(null);
  const [connected, setConnected] = useState(Boolean(socket?.connected));
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState('all');
  const [liveEventPage, setLiveEventPage] = useState(1);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const pausedRef = useRef(paused);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  const filteredEvents = useMemo(() => {
    if (filter === 'all') {
      return events;
    }

    return events.filter(event => event.type === filter);
  }, [events, filter]);

  const liveEventPageCount = Math.max(
    1,
    Math.ceil(filteredEvents.length / LIVE_EVENTS_PER_PAGE)
  );

  const safeLiveEventPage = Math.min(
    Math.max(liveEventPage, 1),
    liveEventPageCount
  );

  const visibleEvents = useMemo(() => {
    const start = (safeLiveEventPage - 1) * LIVE_EVENTS_PER_PAGE;
    const end = start + LIVE_EVENTS_PER_PAGE;

    return filteredEvents.slice(start, end);
  }, [filteredEvents, safeLiveEventPage]);

  useEffect(() => {
    setLiveEventPage(1);
  }, [filter]);

  useEffect(() => {
    if (liveEventPage > liveEventPageCount) {
      setLiveEventPage(liveEventPageCount);
    }
  }, [liveEventPage, liveEventPageCount]);

  const selectedEvent = useMemo(() => {
    return events.find(event => event.id === selectedEventId) || events[0] || null;
  }, [events, selectedEventId]);

  const counters = useMemo(() => {
    const attacks = events.filter(event => event.type === 'attack').length;
    const blocked = events.filter(event => String(event.action).includes('block')).length;
    const alerts = events.filter(event => event.type === 'alert').length;
    const critical = events.filter(event => event.severity === 'critical').length;

    return {
      attacks,
      blocked,
      alerts,
      critical
    };
  }, [events]);

  const pushEvent = (event) => {
    if (pausedRef.current) {
      return;
    }

    setEvents(prev => {
      if (prev.some(item => item.id === event.id)) {
        return prev;
      }

      return [event, ...prev].slice(0, MAX_EVENTS);
    });

    setSelectedEventId(prev => prev || event.id);
  };

  const loadInitialData = async () => {
    try {
      setLoading(true);
      setError('');

      const [recentLogs, statsData, healthData] = await Promise.all([
        api.security.getRecentLogs(30),
        api.security.getStats(),
        api.security.getSystemHealth()
      ]);

      const initialEvents = (recentLogs || []).map(logToEvent);

      setEvents(initialEvents);
      setSelectedEventId(initialEvents[0]?.id || '');
      setStats(statsData);
      setHealth(healthData);
    } catch (requestError) {
      console.error('Live monitor initial load failed:', requestError);
      setError(requestError.message || 'Could not load live monitor data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadInitialData();

    const interval = setInterval(() => {
      api.security.getStats()
        .then(setStats)
        .catch(() => {});
    }, 10000);

    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleConnect = () => setConnected(true);
    const handleDisconnect = () => setConnected(false);
    const handleAttack = (payload) => pushEvent(makeEvent('attack', payload));
    const handleBlockedIP = (payload) => pushEvent(makeEvent('blocked-ip', payload));
    const handleAlert = (payload) => pushEvent(makeEvent('alert', payload));
    const handleSystem = (payload) => pushEvent(makeEvent('system', payload));

    socket.on('connect', handleConnect);
    socket.on('disconnect', handleDisconnect);
    socket.on('attack-detected', handleAttack);
    socket.on('ip-blocked', handleBlockedIP);
    socket.on('new-alert', handleAlert);
    socket.on('system-status', handleSystem);

    return () => {
      socket.off('connect', handleConnect);
      socket.off('disconnect', handleDisconnect);
      socket.off('attack-detected', handleAttack);
      socket.off('ip-blocked', handleBlockedIP);
      socket.off('new-alert', handleAlert);
      socket.off('system-status', handleSystem);
    };
  }, []);

  const clearEvents = () => {
    setEvents([]);
    setSelectedEventId('');
    setLiveEventPage(1);
  };

  const goToFirstPage = () => {
    setLiveEventPage(1);
  };

  const goToPreviousPage = () => {
    setLiveEventPage(page => Math.max(1, page - 1));
  };

  const goToNextPage = () => {
    setLiveEventPage(page => Math.min(liveEventPageCount, page + 1));
  };

  const goToLastPage = () => {
    setLiveEventPage(liveEventPageCount);
  };

  const visibleStart = filteredEvents.length === 0
    ? 0
    : ((safeLiveEventPage - 1) * LIVE_EVENTS_PER_PAGE) + 1;

  const visibleEnd = Math.min(
    safeLiveEventPage * LIVE_EVENTS_PER_PAGE,
    filteredEvents.length
  );

  if (loading) {
    return (
      <div className="live10-page">
        <div className="live10-loading">
          <div className="live10-spinner" />
          <h2>Starting live monitor...</h2>
          <p>Connecting to SecureWatch real-time event stream.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="live10-page">
      <div className="live10-hero">
        <div>
          <span className="live10-eyebrow">Real-time Monitoring</span>
          <h2>Live Security Feed</h2>
          <p>
            Watch attacks, blocked IPs, alerts, system updates, matched rules,
            evidence, and ML signals arrive in real time.
          </p>
        </div>

        <div className="live10-hero-actions">
          <div className={`live10-socket-pill ${connected ? 'connected' : 'disconnected'}`}>
            <span />
            {connected ? 'Socket connected' : 'Socket disconnected'}
          </div>

          <button
            type="button"
            className="live10-secondary-btn"
            onClick={() => setPaused(prev => !prev)}
          >
            {paused ? 'Resume Feed' : 'Pause Feed'}
          </button>

          <button
            type="button"
            className="live10-secondary-btn"
            onClick={clearEvents}
          >
            Clear
          </button>

          <button
            type="button"
            className="live10-primary-btn"
            onClick={loadInitialData}
          >
            Reload
          </button>
        </div>
      </div>

      {error && (
        <div className="live10-error">
          {error}
        </div>
      )}

      <div className="live10-stat-grid">
        <StatCard
          label="Live Feed Events"
          value={events.length}
          subtext={`max ${MAX_EVENTS} retained`}
          tone="cyan"
        />

        <StatCard
          label="Attack Events"
          value={counters.attacks}
          subtext={`${stats?.recentAttacks || 0} recent backend attacks`}
          tone="red"
        />

        <StatCard
          label="Blocked Events"
          value={counters.blocked}
          subtext={`${stats?.blockedIPs || 0} blocked IPs`}
          tone="green"
        />

        <StatCard
          label="Critical Events"
          value={counters.critical}
          subtext="visible feed"
          tone="orange"
        />

        <StatCard
          label="Alerts"
          value={counters.alerts}
          subtext={`${stats?.alertCount || 0} stored alerts`}
          tone="purple"
        />

        <StatCard
          label="Backend"
          value={health?.status || 'Unknown'}
          subtext={health?.nodeVersion || 'N/A'}
          tone="blue"
        />
      </div>

      <div className="live10-filter-bar">
        <button
          type="button"
          className={filter === 'all' ? 'active' : ''}
          onClick={() => setFilter('all')}
        >
          All
        </button>

        <button
          type="button"
          className={filter === 'attack' ? 'active' : ''}
          onClick={() => setFilter('attack')}
        >
          Attacks
        </button>

        <button
          type="button"
          className={filter === 'blocked-ip' ? 'active' : ''}
          onClick={() => setFilter('blocked-ip')}
        >
          Blocked IPs
        </button>

        <button
          type="button"
          className={filter === 'alert' ? 'active' : ''}
          onClick={() => setFilter('alert')}
        >
          Alerts
        </button>

        <button
          type="button"
          className={filter === 'system' ? 'active' : ''}
          onClick={() => setFilter('system')}
        >
          System
        </button>

        {paused && (
          <span className="live10-paused-pill">
            Feed paused
          </span>
        )}
      </div>

      <div className="live10-layout">
        <section className="live10-panel live10-feed-panel">
          <div className="live10-panel-header">
            <div>
              <h3>Event Stream</h3>
              <p>
                {filteredEvents.length === 0
                  ? 'No visible events'
                  : `Showing ${visibleStart}-${visibleEnd} of ${filteredEvents.length} event(s)`}
              </p>
            </div>
          </div>

          <div className="live10-feed-list">
            {filteredEvents.length === 0 ? (
              <div className="live10-empty">
                No events match the current filter.
              </div>
            ) : (
              visibleEvents.map(event => (
                <LiveEventRow
                  key={event.id}
                  event={event}
                  selected={selectedEvent?.id === event.id}
                  onClick={() => setSelectedEventId(event.id)}
                />
              ))
            )}
          </div>

          {filteredEvents.length > LIVE_EVENTS_PER_PAGE ? (
            <div className="live10-pagination">
              <div className="live10-pagination-info">
                Showing <strong>{visibleStart}</strong>-<strong>{visibleEnd}</strong> of <strong>{filteredEvents.length}</strong>
              </div>

              <div className="live10-pagination-actions">
                <button
                  type="button"
                  disabled={safeLiveEventPage <= 1}
                  onClick={goToFirstPage}
                >
                  First
                </button>

                <button
                  type="button"
                  disabled={safeLiveEventPage <= 1}
                  onClick={goToPreviousPage}
                >
                  Previous
                </button>

                <span>Page {safeLiveEventPage} / {liveEventPageCount}</span>

                <button
                  type="button"
                  disabled={safeLiveEventPage >= liveEventPageCount}
                  onClick={goToNextPage}
                >
                  Next
                </button>

                <button
                  type="button"
                  disabled={safeLiveEventPage >= liveEventPageCount}
                  onClick={goToLastPage}
                >
                  Last
                </button>
              </div>
            </div>
          ) : null}
        </section>

        <aside className="live10-panel live10-detail-panel">
          <DetailPanel event={selectedEvent} />
        </aside>
      </div>
    </div>
  );
}

export default LiveMonitor;