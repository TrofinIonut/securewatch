import React, { useEffect, useMemo, useState } from 'react';

import api from '../services/api';

import './AttackSignatures.css';

const SIGNATURES_PER_PAGE = 8;

function formatDate(value) {
  if (!value) return 'N/A';

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return value;
  }
}

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function formatPercent(value) {
  const number = Number(value || 0);

  if (number <= 1) {
    return `${(number * 100).toFixed(1)}%`;
  }

  return `${number.toFixed(1)}%`;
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

function getMax(items, key = 'count') {
  if (!Array.isArray(items) || items.length === 0) {
    return 1;
  }

  return Math.max(...items.map(item => Number(item[key] || 0)), 1);
}

function normalizeSignature(raw) {
  const signature = raw || {};
  const hash =
    signature.hash ||
    signature.signature ||
    signature.signatureHash ||
    signature._id ||
    signature.id ||
    'unknown-signature';

  return {
    ...signature,
    id: hash,
    hash,
    attackType: cleanAttackName(signature.attackType || signature.type || 'Unknown'),
    severity: signature.severity || 'medium',
    endpoint: signature.endpoint || signature.path || 'N/A',
    method: signature.method || 'N/A',
    count: Number(signature.count || signature.hitCount || signature.occurrences || 1),
    confidence: Number(signature.confidence || signature.probability || 0),
    score: Number(signature.score || signature.averageScore || 0),
    firstSeen: signature.firstSeen || signature.createdAt || signature.timestamp,
    lastSeen: signature.lastSeen || signature.updatedAt || signature.timestamp,
    sourceIP: signature.ip || signature.sourceIP || signature.lastIP || 'N/A',
    payloadPreview:
      signature.payloadPreview ||
      signature.normalizedPreview ||
      signature.rawPreview ||
      signature.pattern ||
      'No preview stored'
  };
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`sig14-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function EmptyState({ text }) {
  return (
    <div className="sig14-empty">
      {text}
    </div>
  );
}

function SignatureRow({ signature, selected, onClick }) {
  return (
    <button
      type="button"
      className={`sig14-signature-row ${selected ? 'selected' : ''}`}
      onClick={onClick}
    >
      <div className="sig14-signature-main">
        <span className={`sig14-severity-dot ${getSeverityClass(signature.severity)}`} />

        <div>
          <strong>{signature.attackType}</strong>
          <p>{signature.payloadPreview}</p>
        </div>
      </div>

      <div>
        <span className={`sig14-severity ${getSeverityClass(signature.severity)}`}>
          {signature.severity}
        </span>
      </div>

      <div className="sig14-mini-meta">
        <span>Hits</span>
        <strong>{formatNumber(signature.count)}</strong>
      </div>

      <div className="sig14-mini-meta">
        <span>Score</span>
        <strong>{formatNumber(signature.score)}</strong>
      </div>

      <div className="sig14-time">
        {formatDate(signature.lastSeen)}
      </div>
    </button>
  );
}

function SignatureDetail({ signature }) {
  if (!signature) {
    return (
      <div className="sig14-detail-empty">
        <h3>Select a signature</h3>
        <p>Click a signature to inspect its hash, attack type, endpoint, payload preview, and timestamps.</p>
      </div>
    );
  }

  return (
    <div className="sig14-detail">
      <div className="sig14-detail-header">
        <div>
          <span className="sig14-eyebrow">Selected Signature</span>
          <h3>{signature.attackType}</h3>
          <p>{signature.hash}</p>
        </div>

        <span className={`sig14-detail-severity ${getSeverityClass(signature.severity)}`}>
          {signature.severity}
        </span>
      </div>

      <div className="sig14-detail-grid">
        <div>
          <span>Attack Type</span>
          <strong>{signature.attackType}</strong>
        </div>

        <div>
          <span>Severity</span>
          <strong>{signature.severity}</strong>
        </div>

        <div>
          <span>Hit Count</span>
          <strong>{formatNumber(signature.count)}</strong>
        </div>

        <div>
          <span>Risk Score</span>
          <strong>{formatNumber(signature.score)}</strong>
        </div>

        <div>
          <span>Method</span>
          <strong>{signature.method}</strong>
        </div>

        <div>
          <span>Endpoint</span>
          <strong>{signature.endpoint}</strong>
        </div>

        <div>
          <span>Source IP</span>
          <strong>{signature.sourceIP}</strong>
        </div>

        <div>
          <span>Confidence</span>
          <strong>{formatPercent(signature.confidence)}</strong>
        </div>
      </div>

      <section className="sig14-detail-section">
        <h4>Payload / Pattern Preview</h4>
        <pre>{signature.payloadPreview}</pre>
      </section>

      <section className="sig14-detail-section">
        <h4>Timeline</h4>

        <div className="sig14-timeline-grid">
          <div>
            <span>First Seen</span>
            <strong>{formatDate(signature.firstSeen)}</strong>
          </div>

          <div>
            <span>Last Seen</span>
            <strong>{formatDate(signature.lastSeen)}</strong>
          </div>
        </div>
      </section>

      <section className="sig14-detail-section">
        <h4>Raw Signature Object</h4>
        <pre>{JSON.stringify(signature, null, 2)}</pre>
      </section>
    </div>
  );
}

function MatrixCard({ row }) {
  const coverage = Number(row.ruleCount || 0);
  const detections = Number(row.detections || 0);

  return (
    <div className="sig14-matrix-card">
      <div>
        <strong>{row.attackType}</strong>
        <span>{row.category}</span>
      </div>

      <div className="sig14-matrix-grid">
        <div>
          <span>Rules</span>
          <b>{coverage}</b>
        </div>

        <div>
          <span>Detections</span>
          <b>{detections}</b>
        </div>

        <div>
          <span>Blocked</span>
          <b>{row.blocked || 0}</b>
        </div>

        <div>
          <span>Avg Score</span>
          <b>{row.averageScore || 0}</b>
        </div>
      </div>
    </div>
  );
}

function WeightRow({ weight, max }) {
  const width = max > 0
    ? Math.max((Math.abs(Number(weight.weight || 0)) / max) * 100, 3)
    : 3;

  return (
    <div className="sig14-weight-row">
      <div className="sig14-weight-label">
        <strong>{weight.feature}</strong>
        <span>{Number(weight.weight || 0).toFixed(2)}</span>
      </div>

      <div className="sig14-weight-track">
        <div
          className="sig14-weight-fill"
          style={{ width: `${width}%` }}
        />
      </div>
    </div>
  );
}

function AttackSignatures() {
  const [signatures, setSignatures] = useState([]);
  const [model, setModel] = useState(null);
  const [matrix, setMatrix] = useState([]);

  const [selectedId, setSelectedId] = useState('');
  const [signaturePage, setSignaturePage] = useState(1);
  const [filters, setFilters] = useState({
    search: '',
    attackType: '',
    severity: ''
  });

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [training, setTraining] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [error, setError] = useState('');

  const loadData = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const [signatureData, modelData, matrixData] = await Promise.all([
        api.security.getSignatures(),
        api.security.getModel(),
        api.security.getDetectionMatrix()
      ]);

      const normalizedSignatures = (Array.isArray(signatureData) ? signatureData : [])
        .map(normalizeSignature)
        .sort((a, b) => b.count - a.count);

      setSignatures(normalizedSignatures);
      setSelectedId(prev => prev || normalizedSignatures[0]?.id || '');
      setModel(modelData || null);
      setMatrix(matrixData?.matrix || []);
    } catch (requestError) {
      console.error('Could not load signatures:', requestError);
      setError(requestError.message || 'Could not load attack signatures.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const filteredSignatures = useMemo(() => {
    const search = filters.search.trim().toLowerCase();

    return signatures.filter(signature => {
      if (filters.severity && signature.severity !== filters.severity) {
        return false;
      }

      if (
        filters.attackType &&
        !signature.attackType.toLowerCase().includes(filters.attackType.toLowerCase())
      ) {
        return false;
      }

      if (search) {
        const haystack = [
          signature.hash,
          signature.attackType,
          signature.endpoint,
          signature.method,
          signature.sourceIP,
          signature.payloadPreview,
          signature.severity
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();

        if (!haystack.includes(search)) {
          return false;
        }
      }

      return true;
    });
  }, [signatures, filters]);

  const signaturePageCount = Math.max(
    1,
    Math.ceil(filteredSignatures.length / SIGNATURES_PER_PAGE)
  );

  const safeSignaturePage = Math.min(
    Math.max(signaturePage, 1),
    signaturePageCount
  );

  const signatureStartIndex = (safeSignaturePage - 1) * SIGNATURES_PER_PAGE;
  const signatureEndIndex = Math.min(
    signatureStartIndex + SIGNATURES_PER_PAGE,
    filteredSignatures.length
  );

  const visibleSignatures = useMemo(() => {
    return filteredSignatures.slice(signatureStartIndex, signatureEndIndex);
  }, [filteredSignatures, signatureStartIndex, signatureEndIndex]);

  useEffect(() => {
    setSignaturePage(1);
  }, [filters]);

  useEffect(() => {
    if (signaturePage > signaturePageCount) {
      setSignaturePage(signaturePageCount);
    }
  }, [signaturePage, signaturePageCount]);

  const selectedSignature = useMemo(() => {
    return filteredSignatures.find(item => item.id === selectedId) ||
      filteredSignatures[0] ||
      signatures[0] ||
      null;
  }, [filteredSignatures, signatures, selectedId]);

  const attackTypes = useMemo(() => {
    return Array.from(new Set(signatures.map(item => item.attackType))).sort();
  }, [signatures]);

  const summary = useMemo(() => {
    const totalHits = signatures.reduce((sum, item) => sum + Number(item.count || 0), 0);
    const critical = signatures.filter(item => item.severity === 'critical').length;
    const high = signatures.filter(item => item.severity === 'high').length;
    const uniqueTypes = new Set(signatures.map(item => item.attackType)).size;

    return {
      total: signatures.length,
      totalHits,
      critical,
      high,
      uniqueTypes
    };
  }, [signatures]);

  const modelSummary = model?.summary || model?.model || model || {};
  const topWeights =
    model?.summary?.topWeights ||
    model?.model?.topWeights ||
    model?.topWeights ||
    [];

  const maxWeight = useMemo(() => {
    if (!topWeights.length) return 1;
    return Math.max(...topWeights.map(item => Math.abs(Number(item.weight || 0))), 1);
  }, [topWeights]);

  const activeMatrix = useMemo(() => {
    return (matrix || [])
      .filter(row => Number(row.detections || 0) > 0)
      .sort((a, b) => Number(b.detections || 0) - Number(a.detections || 0))
      .slice(0, 8);
  }, [matrix]);

  const updateFilter = (key, value) => {
    setFilters(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const resetFilters = () => {
    setFilters({
      search: '',
      attackType: '',
      severity: ''
    });
  };

  const trainModel = async () => {
    try {
      setTraining(true);
      setActionMessage('Training model with available analyst feedback...');

      const response = await api.security.trainModel();

      setActionMessage(response.message || 'Model training completed.');
      await loadData({ silent: true });
    } catch (requestError) {
      console.error('Training failed:', requestError);
      setActionMessage(requestError.message || 'Model training failed.');
    } finally {
      setTraining(false);
    }
  };

  const copySelected = async () => {
    if (!selectedSignature) return;

    try {
      await navigator.clipboard.writeText(JSON.stringify(selectedSignature, null, 2));
      setActionMessage('Signature JSON copied to clipboard.');
    } catch (copyError) {
      setActionMessage('Could not copy signature JSON.');
    }
  };

  if (loading) {
    return (
      <div className="sig14-page">
        <div className="sig14-loading">
          <div className="sig14-spinner" />
          <h2>Loading attack signatures...</h2>
          <p>Reading known signatures, model status, and detection matrix coverage.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="sig14-page">
      <div className="sig14-hero">
        <div>
          <span className="sig14-eyebrow">Detection Intelligence</span>
          <h2>Attack Signatures</h2>
          <p>
            Analyze repeated attack patterns, known payload signatures,
            detection coverage, and the learning model used by SecureWatch.
          </p>
        </div>

        <div className="sig14-hero-actions">
          <button
            type="button"
            className="sig14-secondary-btn"
            onClick={() => loadData()}
            disabled={refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>

          <button
            type="button"
            className="sig14-primary-btn"
            onClick={trainModel}
            disabled={training}
          >
            {training ? 'Training...' : 'Train Model'}
          </button>
        </div>
      </div>

      {error && (
        <div className="sig14-error">
          {error}
        </div>
      )}

      {actionMessage && (
        <div className="sig14-message">
          {actionMessage}
        </div>
      )}

      <div className="sig14-stat-grid">
        <StatCard label="Known Signatures" value={formatNumber(summary.total)} subtext="stored fingerprints" tone="cyan" />
        <StatCard label="Total Hits" value={formatNumber(summary.totalHits)} subtext="signature observations" tone="green" />
        <StatCard label="Attack Types" value={formatNumber(summary.uniqueTypes)} subtext="unique categories" tone="purple" />
        <StatCard label="Critical" value={formatNumber(summary.critical)} subtext="critical signatures" tone="red" />
        <StatCard label="High" value={formatNumber(summary.high)} subtext="high severity signatures" tone="orange" />
        <StatCard label="Model Threshold" value={modelSummary.threshold ?? 0.7} subtext={`${formatNumber(modelSummary.labeledLogs)} labeled logs`} tone="blue" />
      </div>

      <div className="sig14-layout">
        <section className="sig14-panel sig14-feed-panel">
          <div className="sig14-panel-header">
            <div>
              <h3>Signature Registry</h3>
              <p>{filteredSignatures.length} visible signature(s)</p>
            </div>

            <button type="button" className="sig14-secondary-btn" onClick={resetFilters}>
              Reset Filters
            </button>
          </div>

          <div className="sig14-filters">
            <input
              value={filters.search}
              onChange={(event) => updateFilter('search', event.target.value)}
              placeholder="Search hash, endpoint, payload..."
            />

            <select
              value={filters.attackType}
              onChange={(event) => updateFilter('attackType', event.target.value)}
            >
              <option value="">All attack types</option>
              {attackTypes.map(type => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>

            <select
              value={filters.severity}
              onChange={(event) => updateFilter('severity', event.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="sig14-signature-list">
            {filteredSignatures.length === 0 ? (
              <EmptyState text="No signatures match the current filters." />
            ) : (
              filteredSignatures.slice((safeSignaturePage - 1) * SIGNATURES_PER_PAGE, safeSignaturePage * SIGNATURES_PER_PAGE).map(signature => (
                <SignatureRow
                  key={signature.id}
                  signature={signature}
                  selected={selectedSignature?.id === signature.id}
                  onClick={() => setSelectedId(signature.id)}
                />
              ))
            )}
          </div>
        </section>

        <aside className="sig14-panel sig14-detail-panel">
          <SignatureDetail signature={selectedSignature} />

          {selectedSignature && (
            <button
              type="button"
              className="sig14-secondary-btn sig14-copy-btn"
              onClick={copySelected}
            >
              Copy Signature JSON
            </button>
          )}
        </aside>
      </div>

      <div className="sig14-bottom-grid">
        <section className="sig14-panel">
          <div className="sig14-panel-header">
            <div>
              <h3>Learning Model</h3>
              <p>Top weighted features used by the adaptive scoring model.</p>
            </div>
          </div>

          <div className="sig14-model-grid">
            <div className="sig14-model-summary">
              <div>
                <span>Labeled Logs</span>
                <strong>{formatNumber(modelSummary.labeledLogs)}</strong>
              </div>

              <div>
                <span>Positive</span>
                <strong>{formatNumber(modelSummary.positiveLogs)}</strong>
              </div>

              <div>
                <span>Negative</span>
                <strong>{formatNumber(modelSummary.negativeLogs)}</strong>
              </div>

              <div>
                <span>Threshold</span>
                <strong>{modelSummary.threshold ?? 0.7}</strong>
              </div>
            </div>

            <div className="sig14-weight-list">
              {topWeights.length === 0 ? (
                <EmptyState text="No model weights available yet." />
              ) : (
                topWeights.slice(0, 10).map(weight => (
                  <WeightRow
                    key={weight.feature}
                    weight={weight}
                    max={maxWeight}
                  />
                ))
              )}
            </div>
          </div>
        </section>

        <section className="sig14-panel">
          <div className="sig14-panel-header">
            <div>
              <h3>Active Detection Matrix</h3>
              <p>Attack types with recent detections.</p>
            </div>
          </div>

          <div className="sig14-matrix-list">
            {activeMatrix.length === 0 ? (
              <EmptyState text="No active matrix detections yet." />
            ) : (
              activeMatrix.map(row => (
                <MatrixCard key={row.attackType} row={row} />
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

export default AttackSignatures;
