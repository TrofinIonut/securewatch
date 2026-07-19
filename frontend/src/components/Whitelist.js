import React, { useEffect, useMemo, useState } from 'react';
import { apiClient } from '../services/api';
import './Whitelist.css';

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
    return value;
  }
}

function normalizeEntry(entry) {
  const ip =
    entry?.ip ||
    entry?.ipAddress ||
    entry?.address ||
    '';

  return {
    id: entry?._id || entry?.id || ip,
    ip,
    reason: entry?.reason || entry?.note || 'No reason provided',
    addedAt: entry?.addedAt || entry?.createdAt || entry?.timestamp || null,
    raw: entry
  };
}

function safeArray(payload) {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (Array.isArray(payload?.data)) {
    return payload.data;
  }

  if (Array.isArray(payload?.whitelist)) {
    return payload.whitelist;
  }

  if (Array.isArray(payload?.items)) {
    return payload.items;
  }

  return [];
}

function isLocalIp(ip) {
  return ip === '127.0.0.1' || ip === '::1' || ip === 'localhost';
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`wl17-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Whitelist() {
  const [entries, setEntries] = useState([]);
  const [form, setForm] = useState({
    ip: '',
    reason: ''
  });
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [removingIp, setRemovingIp] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadWhitelist = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const response = await apiClient.get('/security/whitelist');
      const normalized = safeArray(response.data)
        .map(normalizeEntry)
        .filter(item => item.ip)
        .sort((a, b) => {
          const dateA = new Date(a.addedAt || 0).getTime();
          const dateB = new Date(b.addedAt || 0).getTime();
          return dateB - dateA;
        });

      setEntries(normalized);
    } catch (requestError) {
      console.error('Failed to load whitelist:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load whitelist.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadWhitelist();
  }, []);

  const filteredEntries = useMemo(() => {
    const term = search.trim().toLowerCase();

    if (!term) {
      return entries;
    }

    return entries.filter(entry => {
      const haystack = `${entry.ip} ${entry.reason}`.toLowerCase();
      return haystack.includes(term);
    });
  }, [entries, search]);

  const summary = useMemo(() => {
    const localhostCount = entries.filter(entry => isLocalIp(entry.ip)).length;
    const customReasonCount = entries.filter(
      entry => entry.reason && entry.reason !== 'No reason provided'
    ).length;

    return {
      total: entries.length,
      localhostCount,
      customReasonCount,
      visible: filteredEntries.length
    };
  }, [entries, filteredEntries]);

  const updateForm = (key, value) => {
    setForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const handleAdd = async (event) => {
    event.preventDefault();

    if (!form.ip.trim()) {
      setError('Please enter an IP address.');
      return;
    }

    try {
      setSaving(true);
      setError('');
      setMessage('');

      const payload = {
        ip: form.ip.trim(),
        reason: form.reason.trim()
      };

      const response = await apiClient.post('/security/whitelist', payload);

      setMessage(response.data?.message || 'IP added to whitelist successfully.');
      setForm({
        ip: '',
        reason: ''
      });

      await loadWhitelist({ silent: true });
    } catch (requestError) {
      console.error('Failed to add whitelist IP:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not add IP to whitelist.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async (ip) => {
    const confirmed = window.confirm(`Remove ${ip} from the whitelist?`);

    if (!confirmed) {
      return;
    }

    try {
      setRemovingIp(ip);
      setError('');
      setMessage('');

      const response = await apiClient.post('/security/unwhitelist', { ip });

      setMessage(response.data?.message || `Removed ${ip} from whitelist.`);
      await loadWhitelist({ silent: true });
    } catch (requestError) {
      console.error('Failed to remove whitelist IP:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not remove IP from whitelist.'
      );
    } finally {
      setRemovingIp('');
    }
  };
  if (loading) {
    return (
      <div className="wl17-page">
        <div className="wl17-loading">
          <div className="wl17-spinner" />
          <h2>Loading trusted IPs...</h2>
          <p>Fetching SecureWatch whitelist entries.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="wl17-page">
      <div className="wl17-hero">
        <div>
          <span className="wl17-eyebrow">Access Control</span>
          <h2>Trusted IP Management</h2>
          <p>
            Manage trusted addresses that should be exempt from automatic blocking.
            Use this list for internal systems, known safe integrations, and secure
            development environments.
          </p>
        </div>

        <div className="wl17-hero-actions">
          <button
            type="button"
            className="wl17-secondary-btn"
            onClick={() => loadWhitelist()}
            disabled={refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {message ? <div className="wl17-message">{message}</div> : null}
      {error ? <div className="wl17-error">{error}</div> : null}

      <div className="wl17-stat-grid">
        <StatCard
          label="Trusted IPs"
          value={summary.total}
          subtext="total whitelist entries"
          tone="green"
        />
        <StatCard
          label="Local Entries"
          value={summary.localhostCount}
          subtext="localhost and loopback addresses"
          tone="cyan"
        />
        <StatCard
          label="Documented"
          value={summary.customReasonCount}
          subtext="entries with custom reasons"
          tone="purple"
        />
        <StatCard
          label="Visible"
          value={summary.visible}
          subtext="filtered records"
          tone="blue"
        />
      </div>

      <div className="wl17-top-grid">
        <section className="wl17-panel">
          <div className="wl17-panel-header">
            <div>
              <h3>Add Trusted IP</h3>
              <p>Create a new whitelist entry with an optional reason.</p>
            </div>
          </div>

          <form className="wl17-form" onSubmit={handleAdd}>
            <label>
              IP Address
              <input
                type="text"
                placeholder="e.g. 127.0.0.1"
                value={form.ip}
                onChange={(event) => updateForm('ip', event.target.value)}
              />
            </label>

            <label>
              Reason
              <textarea
                rows="4"
                placeholder="Optional note, e.g. Local development access"
                value={form.reason}
                onChange={(event) => updateForm('reason', event.target.value)}
              />
            </label>

            <button
              type="submit"
              className="wl17-primary-btn"
              disabled={saving}
            >
              {saving ? 'Adding...' : 'Add to Whitelist'}
            </button>
          </form>
        </section>

        <section className="wl17-panel">
          <div className="wl17-panel-header">
            <div>
              <h3>Usage Guidance</h3>
              <p>Best practices for trusted source management.</p>
            </div>
          </div>

          <div className="wl17-guidance-list">
            <div className="wl17-guidance-card">
              <strong>Use sparingly</strong>
              <p>Only trust systems and addresses you fully control or explicitly approve.</p>
            </div>

            <div className="wl17-guidance-card">
              <strong>Add a reason</strong>
              <p>Document why the IP is trusted so future reviews remain clear and auditable.</p>
            </div>

            <div className="wl17-guidance-card">
              <strong>Review regularly</strong>
              <p>Remove outdated addresses to reduce unnecessary access exceptions.</p>
            </div>
          </div>
        </section>
      </div>

      <section className="wl17-panel">
        <div className="wl17-panel-header wl17-list-header">
          <div>
            <h3>Whitelist Entries</h3>
            <p>{filteredEntries.length} visible trusted IP entr{filteredEntries.length === 1 ? 'y' : 'ies'}</p>
          </div>

          <div className="wl17-toolbar">
            <input
              type="text"
              className="wl17-search"
              placeholder="Search by IP or reason..."
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
        </div>

        {filteredEntries.length === 0 ? (
          <div className="wl17-empty">
            No whitelist entries found for the current filter.
          </div>
        ) : (
          <>
            <div className="wl17-table-wrap">
              <table className="wl17-table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Reason</th>
                    <th>Added At</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredEntries.map(entry => (
                    <tr key={entry.id}>
                      <td>
                        <div className="wl17-ip-cell">
                          <span className="wl17-ip-badge">Trusted</span>
                          <strong>{entry.ip}</strong>
                        </div>
                      </td>

                      <td>{entry.reason}</td>
                      <td>{formatDate(entry.addedAt)}</td>

                      <td>
                        <button
                          type="button"
                          className="wl17-danger-btn"
                          onClick={() => handleRemove(entry.ip)}
                          disabled={removingIp === entry.ip}
                        >
                          {removingIp === entry.ip ? 'Removing...' : 'Remove'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="wl17-mobile-list">
              {filteredEntries.map(entry => (
                <div key={entry.id} className="wl17-mobile-card">
                  <div className="wl17-mobile-card-top">
                    <div>
                      <span className="wl17-ip-badge">Trusted</span>
                      <h4>{entry.ip}</h4>
                    </div>

                    <button
                      type="button"
                      className="wl17-danger-btn"
                      onClick={() => handleRemove(entry.ip)}
                      disabled={removingIp === entry.ip}
                    >
                      {removingIp === entry.ip ? 'Removing...' : 'Remove'}
                    </button>
                  </div>

                  <div className="wl17-mobile-meta">
                    <div>
                      <span>Reason</span>
                      <strong>{entry.reason}</strong>
                    </div>

                    <div>
                      <span>Added At</span>
                      <strong>{formatDate(entry.addedAt)}</strong>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </section>
    </div>
  );
}

export default Whitelist;

