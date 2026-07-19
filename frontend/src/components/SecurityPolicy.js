import React, { useEffect, useMemo, useState } from 'react';

import { apiClient } from '../services/api';

import './SecurityPolicy.css';

const DEFAULT_POLICY = {
  protectionMode: 'balanced',

  autoBlockEnabled: true,
  blockRequestScore: 75,
  blockIpScore: 90,
  blockIpAfterAttacks: 3,

  alertThreshold: 'high',

  rateLimitEnabled: true,
  csrfProtectionEnabled: true,
  staticNoiseFilteringEnabled: true,
  honeypotMonitoringEnabled: true,

  learningModelEnabled: true,
  signatureDetectionEnabled: true,
  behaviorAnalysisEnabled: true,

  logSafeRequests: false,
  notifyOnCritical: true,

  retentionDays: 30
};

function normalizePolicy(payload) {
  const policy = payload?.policy || payload || {};

  return {
    ...DEFAULT_POLICY,
    ...policy
  };
}

function getModeDescription(mode) {
  if (mode === 'monitor') {
    return 'Monitor traffic and generate logs without aggressive blocking.';
  }

  if (mode === 'strict') {
    return 'Use aggressive thresholds for stronger automatic protection.';
  }

  return 'Recommended mode for normal protection with balanced blocking.';
}

function getRiskLabel(score) {
  const numberScore = Number(score || 0);

  if (numberScore >= 90) return 'Very strict';
  if (numberScore >= 75) return 'Balanced';
  if (numberScore >= 55) return 'Permissive';

  return 'Monitoring focused';
}

function ToggleSetting({ title, description, checked, onChange }) {
  return (
    <label className="policy19-toggle-row">
      <div>
        <strong>{title}</strong>
        <p>{description}</p>
      </div>

      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
      />

      <span className="policy19-switch" />
    </label>
  );
}

function NumberSetting({ title, description, value, min, max, onChange, suffix }) {
  return (
    <label className="policy19-number-row">
      <div>
        <strong>{title}</strong>
        <p>{description}</p>
      </div>

      <div className="policy19-number-control">
        <input
          type="number"
          min={min}
          max={max}
          value={value}
          onChange={(event) => onChange(Number(event.target.value))}
        />

        {suffix ? <span>{suffix}</span> : null}
      </div>
    </label>
  );
}

function SelectSetting({ title, description, value, onChange, children }) {
  return (
    <label className="policy19-select-row">
      <div>
        <strong>{title}</strong>
        <p>{description}</p>
      </div>

      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
      >
        {children}
      </select>
    </label>
  );
}

function StatusCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`policy19-status-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function SecurityPolicy() {
  const [policy, setPolicy] = useState(DEFAULT_POLICY);
  const [savedPolicy, setSavedPolicy] = useState(DEFAULT_POLICY);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadPolicy = async () => {
    try {
      setLoading(true);
      setError('');

      const response = await apiClient.get('/policy');
      const normalized = normalizePolicy(response.data);

      setPolicy(normalized);
      setSavedPolicy(normalized);
    } catch (requestError) {
      console.error('Could not load security policy:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load security policy.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadPolicy();
  }, []);

  const updatePolicy = (key, value) => {
    setPolicy(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const changed = useMemo(() => {
    return JSON.stringify(policy) !== JSON.stringify(savedPolicy);
  }, [policy, savedPolicy]);

  const activeModules = useMemo(() => {
    return [
      policy.rateLimitEnabled,
      policy.csrfProtectionEnabled,
      policy.staticNoiseFilteringEnabled,
      policy.honeypotMonitoringEnabled,
      policy.learningModelEnabled,
      policy.signatureDetectionEnabled,
      policy.behaviorAnalysisEnabled
    ].filter(Boolean).length;
  }, [policy]);

  const handleSave = async () => {
    try {
      setSaving(true);
      setError('');
      setMessage('');

      const response = await apiClient.put('/policy', policy);
      const normalized = normalizePolicy(response.data);

      setPolicy(normalized);
      setSavedPolicy(normalized);
      setMessage(response.data?.message || 'Security policy saved successfully.');
    } catch (requestError) {
      console.error('Could not save security policy:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not save security policy.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    const confirmed = window.confirm('Reset the security policy to default values?');

    if (!confirmed) {
      return;
    }

    try {
      setSaving(true);
      setError('');
      setMessage('');

      const response = await apiClient.post('/policy/reset');
      const normalized = normalizePolicy(response.data);

      setPolicy(normalized);
      setSavedPolicy(normalized);
      setMessage(response.data?.message || 'Security policy reset successfully.');
    } catch (requestError) {
      console.error('Could not reset security policy:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not reset security policy.'
      );
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="policy19-page">
        <div className="policy19-loading">
          <div className="policy19-spinner" />
          <h2>Loading security policy...</h2>
          <p>Reading active protection settings.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="policy19-page">
      <section className="policy19-hero">
        <div>
          <span className="policy19-eyebrow">Protection Configuration</span>
          <h2>Security Policy</h2>
          <p>
            Configure how SecureWatch scores, logs, alerts, and blocks suspicious
            traffic. These settings represent the active protection posture used by
            the security console.
          </p>
        </div>

        <div className="policy19-hero-actions">
          <button
            type="button"
            className="policy19-secondary-btn"
            onClick={loadPolicy}
            disabled={saving}
          >
            Reload
          </button>

          <button
            type="button"
            className="policy19-secondary-btn"
            onClick={handleReset}
            disabled={saving}
          >
            Reset Defaults
          </button>

          <button
            type="button"
            className="policy19-primary-btn"
            onClick={handleSave}
            disabled={saving || !changed}
          >
            {saving ? 'Saving...' : changed ? 'Save Policy' : 'Saved'}
          </button>
        </div>
      </section>

      {message ? <div className="policy19-message">{message}</div> : null}
      {error ? <div className="policy19-error">{error}</div> : null}

      <section className="policy19-status-grid">
        <StatusCard
          label="Protection Mode"
          value={policy.protectionMode}
          subtext={getModeDescription(policy.protectionMode)}
          tone="cyan"
        />

        <StatusCard
          label="Request Block Score"
          value={policy.blockRequestScore}
          subtext={getRiskLabel(policy.blockRequestScore)}
          tone="orange"
        />

        <StatusCard
          label="IP Block Score"
          value={policy.blockIpScore}
          subtext="risk score required for source blocking"
          tone="red"
        />

        <StatusCard
          label="Active Modules"
          value={`${activeModules}/7`}
          subtext="enabled protection modules"
          tone="green"
        />
      </section>

      <div className="policy19-layout">
        <section className="policy19-panel">
          <div className="policy19-panel-header">
            <div>
              <h3>Core Protection</h3>
              <p>Main controls for request blocking and automated response.</p>
            </div>
          </div>

          <div className="policy19-setting-list">
            <SelectSetting
              title="Protection Mode"
              description={getModeDescription(policy.protectionMode)}
              value={policy.protectionMode}
              onChange={(value) => updatePolicy('protectionMode', value)}
            >
              <option value="monitor">Monitor</option>
              <option value="balanced">Balanced</option>
              <option value="strict">Strict</option>
            </SelectSetting>

            <ToggleSetting
              title="Automatic Blocking"
              description="Allow SecureWatch to automatically block dangerous requests and sources."
              checked={policy.autoBlockEnabled}
              onChange={(value) => updatePolicy('autoBlockEnabled', value)}
            />

            <NumberSetting
              title="Block Request Above Score"
              description="Requests with a risk score above this value should be blocked."
              value={policy.blockRequestScore}
              min={1}
              max={100}
              suffix="/100"
              onChange={(value) => updatePolicy('blockRequestScore', value)}
            />

            <NumberSetting
              title="Block IP Above Score"
              description="Sources that reach this risk score can be added to the denylist."
              value={policy.blockIpScore}
              min={1}
              max={100}
              suffix="/100"
              onChange={(value) => updatePolicy('blockIpScore', value)}
            />

            <NumberSetting
              title="Block IP After Repeated Attacks"
              description="Number of suspicious requests before a source is considered for IP blocking."
              value={policy.blockIpAfterAttacks}
              min={1}
              max={25}
              suffix="hits"
              onChange={(value) => updatePolicy('blockIpAfterAttacks', value)}
            />

            <SelectSetting
              title="Alert Threshold"
              description="Minimum severity required to generate a security alert."
              value={policy.alertThreshold}
              onChange={(value) => updatePolicy('alertThreshold', value)}
            >
              <option value="low">Low and above</option>
              <option value="medium">Medium and above</option>
              <option value="high">High and critical</option>
              <option value="critical">Critical only</option>
            </SelectSetting>
          </div>
        </section>

        <section className="policy19-panel">
          <div className="policy19-panel-header">
            <div>
              <h3>Protection Modules</h3>
              <p>Enable or disable security modules used by the request pipeline.</p>
            </div>
          </div>

          <div className="policy19-setting-list">
            <ToggleSetting
              title="Rate Limiting"
              description="Detect repeated requests and reduce abuse from noisy clients."
              checked={policy.rateLimitEnabled}
              onChange={(value) => updatePolicy('rateLimitEnabled', value)}
            />

            <ToggleSetting
              title="CSRF Protection"
              description="Validate protected state-changing requests using CSRF tokens."
              checked={policy.csrfProtectionEnabled}
              onChange={(value) => updatePolicy('csrfProtectionEnabled', value)}
            />

            <ToggleSetting
              title="Static Noise Filtering"
              description="Ignore browser asset noise such as favicon, static files, images, CSS, and JS."
              checked={policy.staticNoiseFilteringEnabled}
              onChange={(value) => updatePolicy('staticNoiseFilteringEnabled', value)}
            />

            <ToggleSetting
              title="Honeypot Monitoring"
              description="Track requests to fake sensitive paths such as admin backups and config files."
              checked={policy.honeypotMonitoringEnabled}
              onChange={(value) => updatePolicy('honeypotMonitoringEnabled', value)}
            />

            <ToggleSetting
              title="Learning Model"
              description="Use adaptive risk scoring based on extracted request features and feedback."
              checked={policy.learningModelEnabled}
              onChange={(value) => updatePolicy('learningModelEnabled', value)}
            />

            <ToggleSetting
              title="Signature Detection"
              description="Use known payload fingerprints and repeated attack signatures."
              checked={policy.signatureDetectionEnabled}
              onChange={(value) => updatePolicy('signatureDetectionEnabled', value)}
            />

            <ToggleSetting
              title="Behavior Analysis"
              description="Analyze repeated behavior, suspicious endpoints, and request patterns."
              checked={policy.behaviorAnalysisEnabled}
              onChange={(value) => updatePolicy('behaviorAnalysisEnabled', value)}
            />
          </div>
        </section>
      </div>

      <section className="policy19-panel">
        <div className="policy19-panel-header">
          <div>
            <h3>Logging and Retention</h3>
            <p>Control how much data SecureWatch keeps for security review.</p>
          </div>
        </div>

        <div className="policy19-setting-grid">
          <ToggleSetting
            title="Log Safe Requests"
            description="Store normal requests as low-risk records. Usually disabled to avoid noisy logs."
            checked={policy.logSafeRequests}
            onChange={(value) => updatePolicy('logSafeRequests', value)}
          />

          <ToggleSetting
            title="Critical Notifications"
            description="Highlight critical incidents and high-confidence attacks."
            checked={policy.notifyOnCritical}
            onChange={(value) => updatePolicy('notifyOnCritical', value)}
          />

          <NumberSetting
            title="Incident Retention"
            description="Number of days to keep historical incident records."
            value={policy.retentionDays}
            min={1}
            max={365}
            suffix="days"
            onChange={(value) => updatePolicy('retentionDays', value)}
          />
        </div>
      </section>

      <section className="policy19-summary">
        <div>
          <h3>Current Policy Summary</h3>
          <p>
            SecureWatch is running in <strong>{policy.protectionMode}</strong> mode.
            Requests above <strong>{policy.blockRequestScore}</strong> risk score are
            treated as block candidates, while IPs above <strong>{policy.blockIpScore}</strong>
            can be denied automatically when auto-blocking is enabled.
          </p>
        </div>

        <div className="policy19-summary-meta">
          <span>Updated by: {policy.updatedBy || 'system'}</span>
          <span>Updated at: {policy.updatedAt ? new Date(policy.updatedAt).toLocaleString('en-GB') : 'N/A'}</span>
        </div>
      </section>
    </div>
  );
}

export default SecurityPolicy;