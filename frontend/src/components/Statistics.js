import React, { useEffect, useMemo, useState } from 'react';

import api from '../services/api';

import './Statistics.css';

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function formatPercent(value) {
  const number = Number(value || 0);
  return `${number.toFixed(number % 1 === 0 ? 0 : 1)}%`;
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
      minute: '2-digit'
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

function getMaxCount(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return 1;
  }

  return Math.max(...items.map(item => Number(item.count || item.detections || 0)), 1);
}

function mergeAttackTypes(items) {
  const grouped = {};

  (items || []).forEach(item => {
    const key = cleanAttackName(item._id);
    grouped[key] = (grouped[key] || 0) + Number(item.count || 0);
  });

  return Object.entries(grouped)
    .map(([name, count]) => ({
      _id: name,
      count
    }))
    .sort((a, b) => b.count - a.count);
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`stats11-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function BarRow({ label, value, max, tone = 'cyan', subtext }) {
  const width = max > 0 ? Math.max((Number(value || 0) / max) * 100, 2) : 0;

  return (
    <div className="stats11-bar-row">
      <div className="stats11-bar-label">
        <div>
          <strong>{label}</strong>
          {subtext && <span>{subtext}</span>}
        </div>
        <b>{formatNumber(value)}</b>
      </div>

      <div className="stats11-bar-track">
        <div
          className={`stats11-bar-fill tone-${tone}`}
          style={{ width: `${width}%` }}
        />
      </div>
    </div>
  );
}

function TimelineChart({ timeline }) {
  const data = Array.isArray(timeline) ? timeline : [];
  const max = getMaxCount(data);

  return (
    <div className="stats11-timeline">
      {data.map(bucket => {
        const height = max > 0 ? Math.max((Number(bucket.count || 0) / max) * 100, 4) : 4;

        return (
          <div className="stats11-timeline-col" key={bucket.hour}>
            <div className="stats11-timeline-bar-wrap">
              <div
                className="stats11-timeline-bar"
                style={{ height: `${height}%` }}
                title={`${formatDate(bucket.hour)} - ${bucket.count} events`}
              />
            </div>
            <span>{new Date(bucket.hour).getHours().toString().padStart(2, '0')}</span>
          </div>
        );
      })}
    </div>
  );
}

function SeverityCard({ item }) {
  const severity = item._id || 'unknown';

  return (
    <div className={`stats11-severity-card ${getSeverityClass(severity)}`}>
      <span>{severity}</span>
      <strong>{formatNumber(item.count)}</strong>
    </div>
  );
}

function ModelWeightRow({ item, max }) {
  const width = max > 0 ? Math.max((Math.abs(Number(item.weight || 0)) / max) * 100, 3) : 0;

  return (
    <div className="stats11-model-row">
      <div className="stats11-model-label">
        <strong>{item.feature}</strong>
        <span>{Number(item.weight || 0).toFixed(2)}</span>
      </div>

      <div className="stats11-model-track">
        <div
          className="stats11-model-fill"
          style={{ width: `${width}%` }}
        />
      </div>
    </div>
  );
}

function Statistics() {
  const [stats, setStats] = useState(null);
  const [matrix, setMatrix] = useState([]);
  const [health, setHealth] = useState(null);
  const [model, setModel] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const loadStatistics = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setRefreshing(true);
      setError('');

      const [statsData, matrixData, healthData, modelData] = await Promise.all([
        api.security.getStats(),
        api.security.getDetectionMatrix(),
        api.security.getSystemHealth(),
        api.security.getModel()
      ]);

      setStats(statsData);
      setMatrix(matrixData?.matrix || []);
      setHealth(healthData || null);
      setModel(modelData || null);
    } catch (requestError) {
      console.error('Statistics load failed:', requestError);
      setError(requestError.message || 'Could not load statistics.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadStatistics();

    const interval = setInterval(() => {
      loadStatistics({ silent: true });
    }, 15000);

    return () => clearInterval(interval);
  }, []);

  const attackTypes = useMemo(() => {
    return mergeAttackTypes(stats?.attacksByType || []);
  }, [stats]);

  const maxAttackTypeCount = useMemo(() => getMaxCount(attackTypes), [attackTypes]);
  const maxTopIpCount = useMemo(() => getMaxCount(stats?.topIPs || []), [stats]);
  const maxEndpointCount = useMemo(() => getMaxCount(stats?.topEndpoints || []), [stats]);
  const maxRulesCount = useMemo(() => getMaxCount(stats?.topRules || []), [stats]);

  const activeMatrixRows = useMemo(() => {
    return (matrix || [])
      .filter(row => row.detections > 0)
      .sort((a, b) => b.detections - a.detections);
  }, [matrix]);

  const maxMatrixDetections = useMemo(() => {
    return getMaxCount(activeMatrixRows.map(row => ({
      count: row.detections
    })));
  }, [activeMatrixRows]);

  const modelWeights = useMemo(() => {
    const topWeights =
      model?.summary?.topWeights ||
      stats?.model?.topWeights ||
      [];

    return topWeights.slice(0, 10);
  }, [model, stats]);

  const maxModelWeight = useMemo(() => {
    if (modelWeights.length === 0) {
      return 1;
    }

    return Math.max(...modelWeights.map(item => Math.abs(Number(item.weight || 0))), 1);
  }, [modelWeights]);

  const detectionFunnel = useMemo(() => {
    const total = Number(stats?.totalAttacks || 0);
    const blocked = Number(stats?.blockedAttacks || 0);
    const alerts = Number(stats?.alertCount || 0);
    const labeled = Number(stats?.feedback?.confirmedAttackCount || 0) +
      Number(stats?.feedback?.falsePositiveCount || 0);

    return [
      {
        label: 'Detected Incidents',
        value: total,
        percent: total ? 100 : 0
      },
      {
        label: 'Blocked Incidents',
        value: blocked,
        percent: total ? (blocked / total) * 100 : 0
      },
      {
        label: 'Generated Alerts',
        value: alerts,
        percent: total ? (alerts / total) * 100 : 0
      },
      {
        label: 'Analyst Labeled',
        value: labeled,
        percent: total ? (labeled / total) * 100 : 0
      }
    ];
  }, [stats]);

  if (loading && !stats) {
    return (
      <div className="stats11-page">
        <div className="stats11-loading">
          <div className="stats11-spinner" />
          <h2>Loading analytics...</h2>
          <p>Preparing charts, detection matrix, model weights, and security KPIs.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="stats11-page">
      <div className="stats11-hero">
        <div>
          <span className="stats11-eyebrow">Analytics Center</span>
          <h2>Security Statistics</h2>
          <p>
            Analyze attack patterns, blocking efficiency, detection coverage,
            model behavior, false positives, and recent security activity.
          </p>
        </div>

        <div className="stats11-hero-actions">
          <button
            type="button"
            className="stats11-primary-btn"
            onClick={() => loadStatistics()}
            disabled={refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh Analytics'}
          </button>

          <a
            className="stats11-secondary-link"
            href={api.security.getCsvExportUrl()}
            target="_blank"
            rel="noreferrer"
          >
            Export CSV
          </a>
        </div>
      </div>

      {error && (
        <div className="stats11-error">
          {error}
        </div>
      )}

      <div className="stats11-card-grid">
        <StatCard
          label="Total Attacks"
          value={formatNumber(stats?.totalAttacks)}
          subtext={`${formatNumber(stats?.totalStoredLogs || stats?.totalAttacks)} stored logs`}
          tone="red"
        />

        <StatCard
          label="Blocked Attacks"
          value={formatNumber(stats?.blockedAttacks)}
          subtext={`${formatPercent(stats?.protectionEfficiency)} protection efficiency`}
          tone="green"
        />

        <StatCard
          label="Recent 24h"
          value={formatNumber(stats?.recentAttacks)}
          subtext={`${formatNumber(stats?.lastHourAttacks)} in last hour`}
          tone="orange"
        />

        <StatCard
          label="Blocked IPs"
          value={formatNumber(stats?.blockedIPs)}
          subtext="active denylist entries"
          tone="purple"
        />

        <StatCard
          label="Average Score"
          value={formatNumber(stats?.averageScore)}
          subtext="average incident risk"
          tone="cyan"
        />

        <StatCard
          label="False Positive Rate"
          value={formatPercent(stats?.feedback?.falsePositiveRate)}
          subtext={`${formatNumber(stats?.feedback?.falsePositiveCount)} false positives`}
          tone="blue"
        />
      </div>

      <div className="stats11-layout">
        <section className="stats11-panel stats11-wide">
          <div className="stats11-panel-header">
            <div>
              <h3>24 Hour Activity Timeline</h3>
              <p>Hourly incident volume from the backend timeline.</p>
            </div>
          </div>

          <TimelineChart timeline={stats?.timeline || []} />
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Severity Breakdown</h3>
              <p>Incident risk levels.</p>
            </div>
          </div>

          <div className="stats11-severity-grid">
            {(stats?.attacksBySeverity || []).map(item => (
              <SeverityCard key={item._id} item={item} />
            ))}
          </div>
        </section>

        <section className="stats11-panel stats11-wide">
          <div className="stats11-panel-header">
            <div>
              <h3>Attack Type Distribution</h3>
              <p>Normalized categories after visual legacy cleanup.</p>
            </div>
          </div>

          <div className="stats11-bars">
            {attackTypes.length === 0 ? (
              <div className="stats11-empty">No attack type data available.</div>
            ) : (
              attackTypes.slice(0, 12).map(item => (
                <BarRow
                  key={item._id}
                  label={item._id}
                  value={item.count}
                  max={maxAttackTypeCount}
                  tone="cyan"
                />
              ))
            )}
          </div>
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Detection Funnel</h3>
              <p>How events move through the security pipeline.</p>
            </div>
          </div>

          <div className="stats11-funnel">
            {detectionFunnel.map(item => (
              <div className="stats11-funnel-row" key={item.label}>
                <div>
                  <strong>{item.label}</strong>
                  <span>{formatNumber(item.value)}</span>
                </div>

                <div className="stats11-funnel-track">
                  <div
                    className="stats11-funnel-fill"
                    style={{ width: `${Math.min(item.percent, 100)}%` }}
                  />
                </div>

                <b>{formatPercent(item.percent)}</b>
              </div>
            ))}
          </div>
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Top Source IPs</h3>
              <p>Most active detected sources.</p>
            </div>
          </div>

          <div className="stats11-bars">
            {(stats?.topIPs || []).slice(0, 8).map(item => (
              <BarRow
                key={item._id}
                label={item._id}
                value={item.count}
                max={maxTopIpCount}
                tone="purple"
              />
            ))}

            {(stats?.topIPs || []).length === 0 && (
              <div className="stats11-empty">No IP data available.</div>
            )}
          </div>
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Top Endpoints</h3>
              <p>Most frequently attacked endpoints.</p>
            </div>
          </div>

          <div className="stats11-bars">
            {(stats?.topEndpoints || []).slice(0, 8).map(item => (
              <BarRow
                key={item._id}
                label={item._id}
                value={item.count}
                max={maxEndpointCount}
                tone="orange"
              />
            ))}

            {(stats?.topEndpoints || []).length === 0 && (
              <div className="stats11-empty">No endpoint data available.</div>
            )}
          </div>
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Top Triggered Rules</h3>
              <p>Most frequent detection rules.</p>
            </div>
          </div>

          <div className="stats11-bars">
            {(stats?.topRules || []).slice(0, 8).map(item => (
              <BarRow
                key={item._id}
                label={item._id}
                value={item.count}
                max={maxRulesCount}
                tone="red"
              />
            ))}

            {(stats?.topRules || []).length === 0 && (
              <div className="stats11-empty">No modern rule hits yet.</div>
            )}
          </div>
        </section>

        <section className="stats11-panel">
          <div className="stats11-panel-header">
            <div>
              <h3>Learning Model Weights</h3>
              <p>Strongest active ML features.</p>
            </div>
          </div>

          <div className="stats11-model-list">
            {modelWeights.length === 0 ? (
              <div className="stats11-empty">No model weights available.</div>
            ) : (
              modelWeights.map(item => (
                <ModelWeightRow
                  key={item.feature}
                  item={item}
                  max={maxModelWeight}
                />
              ))
            )}
          </div>
        </section>
      </div>

      <section className="stats11-panel">
        <div className="stats11-panel-header">
          <div>
            <h3>Detection Matrix</h3>
            <p>Rules grouped by attack type, including coverage and observed detections.</p>
          </div>

          <div className="stats11-health-pill">
            Backend: {health?.status || 'Unknown'} · Rules: {health?.rules?.totalRules || matrix.length || 0}
          </div>
        </div>

        <div className="stats11-matrix-wrap">
          <table className="stats11-matrix-table">
            <thead>
              <tr>
                <th>Attack Type</th>
                <th>Category</th>
                <th>Rules</th>
                <th>Critical</th>
                <th>High</th>
                <th>Medium</th>
                <th>Detections</th>
                <th>Blocked</th>
                <th>Average Score</th>
              </tr>
            </thead>

            <tbody>
              {(matrix || []).map(row => (
                <tr key={row.attackType}>
                  <td>
                    <strong>{row.attackType}</strong>
                  </td>
                  <td>{row.category}</td>
                  <td>{row.ruleCount}</td>
                  <td>{row.criticalRules}</td>
                  <td>{row.highRules}</td>
                  <td>{row.mediumRules}</td>
                  <td>
                    <div className="stats11-table-bar-cell">
                      <span>{row.detections}</span>
                      <div className="stats11-mini-track">
                        <div
                          className="stats11-mini-fill"
                          style={{
                            width: `${Math.max((Number(row.detections || 0) / maxMatrixDetections) * 100, row.detections ? 3 : 0)}%`
                          }}
                        />
                      </div>
                    </div>
                  </td>
                  <td>{row.blocked}</td>
                  <td>{row.averageScore}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="stats11-panel">
        <div className="stats11-panel-header">
          <div>
            <h3>Model and Feedback Quality</h3>
            <p>Training labels and analyst feedback health.</p>
          </div>
        </div>

        <div className="stats11-quality-grid">
          <div>
            <span>Labeled Logs</span>
            <strong>{formatNumber(stats?.model?.labeledLogs)}</strong>
          </div>

          <div>
            <span>Positive Labels</span>
            <strong>{formatNumber(stats?.model?.positiveLogs)}</strong>
          </div>

          <div>
            <span>Negative Labels</span>
            <strong>{formatNumber(stats?.model?.negativeLogs)}</strong>
          </div>

          <div>
            <span>Confirmed Attacks</span>
            <strong>{formatNumber(stats?.feedback?.confirmedAttackCount)}</strong>
          </div>

          <div>
            <span>False Positives</span>
            <strong>{formatNumber(stats?.feedback?.falsePositiveCount)}</strong>
          </div>

          <div>
            <span>Unlabeled</span>
            <strong>{formatNumber(stats?.feedback?.unlabeledCount)}</strong>
          </div>
        </div>
      </section>
    </div>
  );
}

export default Statistics;