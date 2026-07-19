import React, { useEffect, useMemo, useState } from 'react';

import { apiClient } from '../services/api';

import './Integrations.css';

function formatDate(value) {
  if (!value) {
    return 'Never';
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
    return String(value);
  }
}

function toInlineText(value, fallback = 'N/A') {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }

  return String(value);
}

function buildSnippet(apiKey) {
  const key = apiKey || '<PASTE_API_KEY_HERE>';

  return `const express = require('express');
const securewatchMiddleware = require('./securewatchExpressMiddleware');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(securewatchMiddleware({
  collectorUrl: 'http://localhost:5000/api/collector/inspect',
  apiKey: '${key}',
  failOpen: true,
  timeoutMs: 2500
}));

// Your protected routes below this line
app.get('/api/profile', (req, res) => {
  res.json({ ok: true });
});

app.listen(3001, () => {
  console.log('Protected website running on port 3001');
});`;
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`int27-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Pill({ children, className = '' }) {
  return (
    <span className={`int27-pill ${className}`}>
      {children}
    </span>
  );
}

function Integrations() {
  const [integrations, setIntegrations] = useState([]);
  const [selectedId, setSelectedId] = useState('');
  const [apiKey, setApiKey] = useState('');

  const [form, setForm] = useState({
    name: '',
    description: '',
    targetBaseUrl: '',
    environment: 'development',
    mode: 'monitor',
    isActive: true
  });

  const [editForm, setEditForm] = useState({
    name: '',
    description: '',
    targetBaseUrl: '',
    environment: 'development',
    mode: 'monitor',
    isActive: true
  });

  const [loading, setLoading] = useState(true);
  const [savingCreate, setSavingCreate] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const selectedIntegration = useMemo(() => {
    return integrations.find(item => item.id === selectedId) || null;
  }, [integrations, selectedId]);

  const stats = useMemo(() => {
    return {
      total: integrations.length,
      active: integrations.filter(item => item.isActive).length,
      monitor: integrations.filter(item => item.mode === 'monitor').length,
      blocking: integrations.filter(item => item.mode === 'blocking').length,
      requests: integrations.reduce((sum, item) => sum + Number(item.totalRequests || 0), 0),
      blocked: integrations.reduce((sum, item) => sum + Number(item.blockedRequests || 0), 0)
    };
  }, [integrations]);

  const loadIntegrations = async () => {
    try {
      setLoading(true);
      setError('');

      const response = await apiClient.get('/integrations');
      const loadedIntegrations = Array.isArray(response.data?.integrations)
        ? response.data.integrations
        : [];

      setIntegrations(loadedIntegrations);

      if (!selectedId && loadedIntegrations.length > 0) {
        setSelectedId(loadedIntegrations[0].id);
      }
    } catch (requestError) {
      console.error('Could not load integrations:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load integrations.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIntegrations();
  }, []);

  useEffect(() => {
    if (!selectedIntegration) {
      return;
    }

    setEditForm({
      name: selectedIntegration.name || '',
      description: selectedIntegration.description || '',
      targetBaseUrl: selectedIntegration.targetBaseUrl || '',
      environment: selectedIntegration.environment || 'development',
      mode: selectedIntegration.mode || 'monitor',
      isActive: Boolean(selectedIntegration.isActive)
    });
  }, [selectedIntegration]);

  const updateForm = (key, value) => {
    setForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const updateEditForm = (key, value) => {
    setEditForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const createIntegration = async (event) => {
    event.preventDefault();

    if (!form.name.trim()) {
      setError('Integration name is required.');
      return;
    }

    try {
      setSavingCreate(true);
      setMessage('');
      setError('');
      setApiKey('');

      const response = await apiClient.post('/integrations', form);

      setMessage(response.data?.message || 'Integration created.');
      setApiKey(response.data?.apiKey || '');

      setForm({
        name: '',
        description: '',
        targetBaseUrl: '',
        environment: 'development',
        mode: 'monitor',
        isActive: true
      });

      await loadIntegrations();

      if (response.data?.integration?.id) {
        setSelectedId(response.data.integration.id);
      }
    } catch (requestError) {
      console.error('Could not create integration:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not create integration.'
      );
    } finally {
      setSavingCreate(false);
    }
  };

  const saveSelectedIntegration = async () => {
    if (!selectedIntegration) {
      return;
    }

    try {
      setSavingEdit(true);
      setMessage('');
      setError('');

      const response = await apiClient.put(`/integrations/${encodeURIComponent(selectedIntegration.id)}`, editForm);

      setMessage(response.data?.message || 'Integration updated.');
      await loadIntegrations();
    } catch (requestError) {
      console.error('Could not update integration:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not update integration.'
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const toggleSelectedIntegration = async () => {
    if (!selectedIntegration) {
      return;
    }

    const action = selectedIntegration.isActive ? 'disable' : 'enable';

    if (!window.confirm(`${action === 'disable' ? 'Disable' : 'Enable'} this integration?`)) {
      return;
    }

    try {
      setSavingEdit(true);
      setMessage('');
      setError('');

      const response = await apiClient.put(`/integrations/${encodeURIComponent(selectedIntegration.id)}/${action}`);

      setMessage(response.data?.message || 'Integration status changed.');
      await loadIntegrations();
    } catch (requestError) {
      console.error('Could not change integration status:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not change integration status.'
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const regenerateKey = async () => {
    if (!selectedIntegration) {
      return;
    }

    if (!window.confirm('Regenerate API key? The old key will stop working.')) {
      return;
    }

    try {
      setSavingEdit(true);
      setMessage('');
      setError('');
      setApiKey('');

      const response = await apiClient.post(`/integrations/${encodeURIComponent(selectedIntegration.id)}/regenerate-key`);

      setMessage(response.data?.message || 'API key regenerated.');
      setApiKey(response.data?.apiKey || '');
      await loadIntegrations();
    } catch (requestError) {
      console.error('Could not regenerate API key:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not regenerate API key.'
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const copyApiKey = async () => {
    if (!apiKey) {
      return;
    }

    try {
      await navigator.clipboard.writeText(apiKey);
      setMessage('API key copied.');
    } catch (copyError) {
      setError('Could not copy API key.');
    }
  };

  const copySnippet = async () => {
    try {
      await navigator.clipboard.writeText(buildSnippet(apiKey));
      setMessage('Express middleware snippet copied.');
    } catch (copyError) {
      setError('Could not copy snippet.');
    }
  };

  if (loading) {
    return (
      <div className="int27-page">
        <div className="int27-loading">
          <div className="int27-spinner" />
          <h2>Loading integrations...</h2>
          <p>Fetching protected website connections.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="int27-page">
      <section className="int27-hero">
        <div>
          <span className="int27-eyebrow">Website Protection</span>
          <h2>External Website Integrations</h2>
          <p>
            Connect another Express backend or website to SecureWatch. The protected
            website sends request snapshots to the collector endpoint, and SecureWatch
            returns an allow/block decision.
          </p>
        </div>

        <div className="int27-hero-actions">
          <button type="button" onClick={loadIntegrations}>
            Refresh
          </button>
        </div>
      </section>

      {message ? <div className="int27-message">{message}</div> : null}
      {error ? <div className="int27-error">{error}</div> : null}

      {apiKey ? (
        <section className="int27-key-box">
          <div>
            <span className="int27-eyebrow">Copy API Key Now</span>
            <h3>Integration API key generated</h3>
            <p>This key is only shown once. Save it in the protected website `.env` file.</p>
          </div>

          <pre>{apiKey}</pre>

          <button type="button" onClick={copyApiKey}>
            Copy API Key
          </button>
        </section>
      ) : null}

      <section className="int27-stat-grid">
        <StatCard label="Integrations" value={stats.total} subtext="registered websites" tone="cyan" />
        <StatCard label="Active" value={stats.active} subtext="accepting collector traffic" tone="green" />
        <StatCard label="Monitor Mode" value={stats.monitor} subtext="detect only" tone="purple" />
        <StatCard label="Blocking Mode" value={stats.blocking} subtext="can block requests" tone="orange" />
        <StatCard label="Blocked" value={stats.blocked} subtext={`${stats.requests} inspected`} tone="red" />
      </section>

      <div className="int27-layout">
        <section className="int27-left-column">
          <section className="int27-panel">
            <div className="int27-panel-header">
              <div>
                <h3>Create Integration</h3>
                <p>Register a website/backend that will use SecureWatch protection.</p>
              </div>
            </div>

            <form className="int27-form" onSubmit={createIntegration}>
              <div className="int27-form-grid">
                <label>
                  Name
                  <input
                    value={form.name}
                    onChange={(event) => updateForm('name', event.target.value)}
                    placeholder="My Website"
                  />
                </label>

                <label>
                  Target Base URL
                  <input
                    value={form.targetBaseUrl}
                    onChange={(event) => updateForm('targetBaseUrl', event.target.value)}
                    placeholder="http://localhost:3001"
                  />
                </label>

                <label>
                  Environment
                  <select
                    value={form.environment}
                    onChange={(event) => updateForm('environment', event.target.value)}
                  >
                    <option value="development">Development</option>
                    <option value="staging">Staging</option>
                    <option value="production">Production</option>
                  </select>
                </label>

                <label>
                  Mode
                  <select
                    value={form.mode}
                    onChange={(event) => updateForm('mode', event.target.value)}
                  >
                    <option value="monitor">Monitor only</option>
                    <option value="blocking">Blocking</option>
                  </select>
                </label>
              </div>

              <label>
                Description
                <textarea
                  value={form.description}
                  onChange={(event) => updateForm('description', event.target.value)}
                  placeholder="What website or backend does this protect?"
                  rows={3}
                />
              </label>

              <label className="int27-checkbox-row">
                <input
                  type="checkbox"
                  checked={form.isActive}
                  onChange={(event) => updateForm('isActive', event.target.checked)}
                />
                Integration active
              </label>

              <button type="submit" className="int27-primary-btn" disabled={savingCreate}>
                {savingCreate ? 'Creating...' : 'Create Integration'}
              </button>
            </form>
          </section>

          <section className="int27-panel">
            <div className="int27-panel-header">
              <div>
                <h3>Registered Websites</h3>
                <p>{integrations.length} integration{integrations.length === 1 ? '' : 's'} configured</p>
              </div>
            </div>

            <div className="int27-table-wrap">
              <table className="int27-table">
                <thead>
                  <tr>
                    <th>Website</th>
                    <th>Mode</th>
                    <th>Status</th>
                    <th>Requests</th>
                    <th>Blocked</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>

                <tbody>
                  {integrations.map(item => (
                    <tr
                      key={item.id}
                      className={selectedId === item.id ? 'selected' : ''}
                      onClick={() => setSelectedId(item.id)}
                    >
                      <td>
                        <strong>{item.name}</strong>
                        <span>{item.targetBaseUrl || item.environment}</span>
                      </td>

                      <td>
                        <Pill className={`mode-${item.mode}`}>
                          {item.mode}
                        </Pill>
                      </td>

                      <td>
                        <Pill className={item.isActive ? 'status-active' : 'status-disabled'}>
                          {item.isActive ? 'Active' : 'Disabled'}
                        </Pill>
                      </td>

                      <td>{item.totalRequests || 0}</td>
                      <td>{item.blockedRequests || 0}</td>
                      <td>{formatDate(item.lastSeenAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {integrations.length === 0 ? (
                <div className="int27-empty">
                  No website integrations created yet.
                </div>
              ) : null}
            </div>
          </section>
        </section>

        <aside className="int27-panel int27-detail-panel">
          {!selectedIntegration ? (
            <div className="int27-empty">
              Select an integration to view setup details.
            </div>
          ) : (
            <>
              <div className="int27-detail-header">
                <div>
                  <span className="int27-eyebrow">Selected Integration</span>
                  <h3>{selectedIntegration.name}</h3>
                  <p>{selectedIntegration.id}</p>
                </div>

                <Pill className={selectedIntegration.isActive ? 'status-active' : 'status-disabled'}>
                  {selectedIntegration.isActive ? 'Active' : 'Disabled'}
                </Pill>
              </div>

              <div className="int27-detail-grid">
                <div>
                  <span>Mode</span>
                  <strong>{toInlineText(selectedIntegration.mode)}</strong>
                </div>

                <div>
                  <span>Environment</span>
                  <strong>{toInlineText(selectedIntegration.environment)}</strong>
                </div>

                <div>
                  <span>API Key</span>
                  <strong>{toInlineText(selectedIntegration.apiKeyPrefix)}</strong>
                </div>

                <div>
                  <span>Last Seen</span>
                  <strong>{formatDate(selectedIntegration.lastSeenAt)}</strong>
                </div>
              </div>

              <section className="int27-section">
                <h4>Edit Integration</h4>

                <div className="int27-form">
                  <label>
                    Name
                    <input
                      value={editForm.name}
                      onChange={(event) => updateEditForm('name', event.target.value)}
                    />
                  </label>

                  <label>
                    Target Base URL
                    <input
                      value={editForm.targetBaseUrl}
                      onChange={(event) => updateEditForm('targetBaseUrl', event.target.value)}
                    />
                  </label>

                  <label>
                    Environment
                    <select
                      value={editForm.environment}
                      onChange={(event) => updateEditForm('environment', event.target.value)}
                    >
                      <option value="development">Development</option>
                      <option value="staging">Staging</option>
                      <option value="production">Production</option>
                    </select>
                  </label>

                  <label>
                    Mode
                    <select
                      value={editForm.mode}
                      onChange={(event) => updateEditForm('mode', event.target.value)}
                    >
                      <option value="monitor">Monitor only</option>
                      <option value="blocking">Blocking</option>
                    </select>
                  </label>

                  <label>
                    Description
                    <textarea
                      value={editForm.description}
                      onChange={(event) => updateEditForm('description', event.target.value)}
                      rows={3}
                    />
                  </label>

                  <label className="int27-checkbox-row">
                    <input
                      type="checkbox"
                      checked={editForm.isActive}
                      onChange={(event) => updateEditForm('isActive', event.target.checked)}
                    />
                    Integration active
                  </label>

                  <div className="int27-button-row">
                    <button
                      type="button"
                      className="int27-primary-btn"
                      onClick={saveSelectedIntegration}
                      disabled={savingEdit}
                    >
                      {savingEdit ? 'Saving...' : 'Save Changes'}
                    </button>

                    <button
                      type="button"
                      className={selectedIntegration.isActive ? 'int27-danger-btn' : 'int27-secondary-btn'}
                      onClick={toggleSelectedIntegration}
                      disabled={savingEdit}
                    >
                      {selectedIntegration.isActive ? 'Disable' : 'Enable'}
                    </button>
                  </div>

                  <button
                    type="button"
                    className="int27-danger-btn"
                    onClick={regenerateKey}
                    disabled={savingEdit}
                  >
                    Regenerate API Key
                  </button>
                </div>
              </section>

              <section className="int27-section">
                <h4>Protected Website Setup</h4>
                <p>
                  Copy <strong>backend/integration/securewatchExpressMiddleware.js</strong> into the protected website,
                  then mount it before your routes.
                </p>

                <pre>{buildSnippet(apiKey)}</pre>

                <button type="button" className="int27-secondary-btn" onClick={copySnippet}>
                  Copy Express Snippet
                </button>
              </section>

              <section className="int27-section">
                <h4>Collector Endpoint</h4>

                <pre>POST http://localhost:5000/api/collector/inspect</pre>

                <p>
                  The protected website should send request snapshots with the header:
                </p>

                <pre>x-securewatch-api-key: {'<your_api_key>'}</pre>
              </section>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}

export default Integrations;