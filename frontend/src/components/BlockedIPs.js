import React, { useEffect, useMemo, useState } from 'react';

import api from '../services/api';
import { socket } from '../services/socket';

import './BlockedIPs.css';

function formatDate(value) {
  if (!value) {
    return 'N/A';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return value;
  }
}

function getSeverityClass(severity) {
  const normalized = String(severity || 'medium').toLowerCase();

  if (normalized === 'critical') return 'critical';
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  if (normalized === 'low') return 'low';

  return 'medium';
}

function getSourceLabel(source) {
  if (!source) {
    return 'unknown';
  }

  return String(source).replace(/_/g, ' ');
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`blocked12-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function BlockedIPs() {
  const [blockedIPs, setBlockedIPs] = useState([]);
  const [search, setSearch] = useState('');
  const [newIP, setNewIP] = useState('');
  const [reason, setReason] = useState('Manual block from SecureWatch dashboard');

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(8);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [error, setError] = useState('');

  const loadBlockedIPs = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const data = await api.security.getBlockedIPs();

      const normalized = Array.isArray(data) ? data : [];

      normalized.sort((a, b) => {
        const dateA = new Date(a.lastBlockedAt || a.timestamp || 0).getTime();
        const dateB = new Date(b.lastBlockedAt || b.timestamp || 0).getTime();
        return dateB - dateA;
      });

      setBlockedIPs(normalized);
    } catch (requestError) {
      console.error('Could not load blocked IPs:', requestError);
      setError(requestError.message || 'Could not load blocked IPs.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadBlockedIPs();
  }, []);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleBlocked = () => {
      loadBlockedIPs({ silent: true });
    };

    socket.on('ip-blocked', handleBlocked);
    socket.on('attack-detected', handleBlocked);

    return () => {
      socket.off('ip-blocked', handleBlocked);
      socket.off('attack-detected', handleBlocked);
    };
  }, []);

  const filteredIPs = useMemo(() => {
    const query = search.trim().toLowerCase();

    if (!query) {
      return blockedIPs;
    }

    return blockedIPs.filter(item => {
      const haystack = [
        item.ip,
        item.reason,
        item.source,
        item.lastAttackType,
        item.severity,
        item.notes
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return haystack.includes(query);
    });
  }, [blockedIPs, search]);

  const totalPages = useMemo(() => {
    return Math.max(Math.ceil(filteredIPs.length / pageSize), 1);
  }, [filteredIPs.length, pageSize]);

  useEffect(() => {
    setPage(1);
  }, [search, pageSize]);

  useEffect(() => {
    if (page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages]);

  const visibleIPs = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredIPs.slice(start, start + pageSize);
  }, [filteredIPs, page, pageSize]);

  const pageStart = filteredIPs.length === 0 ? 0 : (page - 1) * pageSize + 1;
  const pageEnd = Math.min(page * pageSize, filteredIPs.length);

  const stats = useMemo(() => {
    const total = blockedIPs.length;
    const automatic = blockedIPs.filter(item => item.source !== 'manual').length;
    const manual = blockedIPs.filter(item => item.source === 'manual').length;
    const critical = blockedIPs.filter(item => item.severity === 'critical').length;
    const repeated = blockedIPs.filter(item => Number(item.blockCount || 0) > 1).length;

    return {
      total,
      automatic,
      manual,
      critical,
      repeated
    };
  }, [blockedIPs]);

  const handleBlockIP = async (event) => {
    event.preventDefault();

    if (!newIP.trim()) {
      setActionMessage('Please enter an IP address.');
      return;
    }

    try {
      setActionMessage('Blocking IP...');

      await api.security.blockIP(newIP.trim(), reason.trim() || 'Manual block from dashboard');

      setNewIP('');
      setReason('Manual block from SecureWatch dashboard');
      setActionMessage('IP blocked successfully.');

      await loadBlockedIPs({ silent: true });
    } catch (requestError) {
      console.error('Block IP failed:', requestError);
      setActionMessage(requestError.message || 'Failed to block IP.');
    }
  };

  const handleUnblock = async (ip) => {
    const confirmed = window.confirm(`Unblock ${ip}?`);

    if (!confirmed) {
      return;
    }

    try {
      setActionMessage(`Unblocking ${ip}...`);

      await api.security.unblockIP({ ip });

      setActionMessage(`${ip} was unblocked.`);
      await loadBlockedIPs({ silent: true });
    } catch (requestError) {
      console.error('Unblock failed:', requestError);
      setActionMessage(requestError.message || 'Failed to unblock IP.');
    }
  };

  const handleWhitelist = async (ip) => {
    const confirmed = window.confirm(`Trust ${ip}? This will move it to the trusted IP list.`);

    if (!confirmed) {
      return;
    }

    try {
      setActionMessage(`Trusting ${ip}...`);

      await api.security.whitelistIP({ ip, reason: 'Moved from blocked list to trusted IPs' });
      await api.security.unblockIP({ ip });

      setActionMessage(`${ip} was trusted and removed from blocked IPs.`);
      await loadBlockedIPs({ silent: true });
    } catch (requestError) {
      console.error('Trust failed:', requestError);
      setActionMessage(requestError.message || 'Failed to trust IP.');
    }
  };

  const goFirst = () => setPage(1);
  const goPrevious = () => setPage(prev => Math.max(prev - 1, 1));
  const goNext = () => setPage(prev => Math.min(prev + 1, totalPages));
  const goLast = () => setPage(totalPages);

  if (loading) {
    return (
      <div className="blocked12-page">
        <div className="blocked12-loading">
          <div className="blocked12-spinner" />
          <h2>Loading blocked IPs...</h2>
          <p>Reading active denylist entries from SecureWatch.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="blocked12-page">
      <div className="blocked12-hero">
        <div>
          <span className="blocked12-eyebrow">Access Control</span>
          <h2>Blocked IPs</h2>
          <p>
            Manage active denylist entries, review automatic blocks, unblock safe addresses,
            or promote known trusted sources to the trusted IP list.
          </p>
        </div>

        <div className="blocked12-hero-actions">
          <button
            type="button"
            className="blocked12-primary-btn"
            onClick={() => loadBlockedIPs()}
            disabled={refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {error && (
        <div className="blocked12-error">
          {error}
        </div>
      )}

      {actionMessage && (
        <div className="blocked12-message">
          {actionMessage}
        </div>
      )}

      <div className="blocked12-stat-grid">
        <StatCard label="Active Blocks" value={stats.total} subtext="currently denied" tone="red" />
        <StatCard label="Automatic" value={stats.automatic} subtext="created by detection engine" tone="orange" />
        <StatCard label="Manual" value={stats.manual} subtext="created from dashboard" tone="cyan" />
        <StatCard label="Critical" value={stats.critical} subtext="critical severity sources" tone="purple" />
        <StatCard label="Repeated Blocks" value={stats.repeated} subtext="block count above 1" tone="green" />
      </div>

      <div className="blocked12-layout">
        <section className="blocked12-panel">
          <div className="blocked12-panel-header">
            <div>
              <h3>Manual Block</h3>
              <p>Add an IP address to the denylist.</p>
            </div>
          </div>

          <form className="blocked12-form" onSubmit={handleBlockIP}>
            <label>
              IP Address
              <input
                value={newIP}
                onChange={(event) => setNewIP(event.target.value)}
                placeholder="203.0.113.25"
              />
            </label>

            <label>
              Reason
              <textarea
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                rows={4}
              />
            </label>

            <button type="submit" className="blocked12-danger-btn">
              Block IP
            </button>
          </form>
        </section>

        <section className="blocked12-panel blocked12-list-panel">
          <div className="blocked12-panel-header blocked12-list-header">
            <div>
              <h3>Active Denylist</h3>
              <p>
                Showing {pageStart}-{pageEnd} of {filteredIPs.length} blocked IPs
              </p>
            </div>

            <div className="blocked12-toolbar">
              <input
                className="blocked12-search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search IP, reason, source..."
              />

              <select
                className="blocked12-page-size"
                value={pageSize}
                onChange={(event) => setPageSize(Number(event.target.value))}
              >
                <option value={5}>5 / page</option>
                <option value={8}>8 / page</option>
                <option value={10}>10 / page</option>
                <option value={15}>15 / page</option>
              </select>
            </div>
          </div>

          <div className="blocked12-table-wrap">
            <table className="blocked12-table">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Reason</th>
                  <th>Severity</th>
                  <th>Source</th>
                  <th>Count</th>
                  <th>Last Blocked</th>
                  <th>Actions</th>
                </tr>
              </thead>

              <tbody>
                {visibleIPs.map(item => (
                  <tr key={item._id || item.ip}>
                    <td>
                      <strong>{item.ip}</strong>
                    </td>

                    <td>
                      <div className="blocked12-reason-cell">
                        <span>{item.reason || 'No reason provided'}</span>
                        {item.lastAttackType && <small>{item.lastAttackType}</small>}
                      </div>
                    </td>

                    <td>
                      <span className={`blocked12-severity ${getSeverityClass(item.severity)}`}>
                        {item.severity || 'medium'}
                      </span>
                    </td>

                    <td>{getSourceLabel(item.source)}</td>

                    <td>{item.blockCount || 1}</td>

                    <td>{formatDate(item.lastBlockedAt || item.timestamp)}</td>

                    <td>
                      <div className="blocked12-row-actions">
                        <button
                          type="button"
                          onClick={() => handleUnblock(item.ip)}
                          className="blocked12-secondary-btn"
                        >
                          Unblock
                        </button>

                        <button
                          type="button"
                          onClick={() => handleWhitelist(item.ip)}
                          className="blocked12-primary-small-btn"
                        >
                          Trust
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {visibleIPs.length === 0 && (
              <div className="blocked12-empty">
                No blocked IPs match the current search.
              </div>
            )}
          </div>

          <div className="blocked12-pagination">
            <div>
              Page <strong>{page}</strong> of <strong>{totalPages}</strong>
            </div>

            <div className="blocked12-pagination-buttons">
              <button type="button" onClick={goFirst} disabled={page === 1}>
                First
              </button>

              <button type="button" onClick={goPrevious} disabled={page === 1}>
                Previous
              </button>

              <button type="button" onClick={goNext} disabled={page === totalPages}>
                Next
              </button>

              <button type="button" onClick={goLast} disabled={page === totalPages}>
                Last
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

export default BlockedIPs;
