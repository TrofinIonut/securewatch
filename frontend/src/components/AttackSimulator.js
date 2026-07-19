import React, { useEffect, useMemo, useState } from 'react';

import api from '../services/api';

import './AttackSimulator.css';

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

function getSeverityClass(severity) {
  const normalized = String(severity || 'medium').toLowerCase();

  if (normalized === 'critical') return 'critical';
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  if (normalized === 'low') return 'low';

  return 'medium';
}

function getOutcomeClass(outcome) {
  const normalized = String(outcome || '').toLowerCase();

  if (normalized === 'blocked') return 'blocked';
  if (normalized === 'rate_limited') return 'rate-limited';
  if (normalized === 'detected') return 'detected';
  if (normalized === 'allowed') return 'allowed';
  if (normalized === 'application_rejected') return 'rejected';

  return 'unknown';
}

function getValidationLabel(result) {
  if (result?.validation?.passed) {
    return 'Passed';
  }

  if (result?.validation?.passed === false) {
    return 'Failed';
  }

  return result?.detected ? 'Detected' : 'Unknown';
}

function getScenarioIcon(id) {
  const icons = {
    'sql-injection': '💉',
    xss: '🧪',
    'path-traversal': '📁',
    'command-injection': '⌨️',
    'brute-force': '🔐',
    csrf: '🪤',
    'rate-limit': '🚦',
    'file-upload': '📦',
    xxe: '📄',
    'ldap-injection': '🧬',
    ssti: '🧩',
    'nosql-injection': '🍃',
    honeypot: '🍯'
  };

  return icons[id] || '🎯';
}

function SummaryCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`lab-summary-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function ScenarioCard({ scenario, selected, onClick }) {
  return (
    <button
      className={`lab-scenario-card ${selected ? 'selected' : ''} ${getSeverityClass(scenario.severity)}`}
      onClick={onClick}
      type="button"
    >
      <div className="lab-scenario-top">
        <div className="lab-scenario-icon">{getScenarioIcon(scenario.id)}</div>
        <div>
          <h4>{scenario.name}</h4>
          <span>{scenario.category}</span>
        </div>
      </div>

      <p>{scenario.description}</p>

      <div className="lab-scenario-meta">
        <span>{scenario.payloadCount} payloads</span>
        <span>{scenario.severity}</span>
      </div>
    </button>
  );
}

function ResultRow({ result, index }) {
  const outcomeClass = getOutcomeClass(result.outcome);
  const validationPassed = result.validation?.passed;

  return (
    <tr>
      <td>{index + 1}</td>
      <td>
        <div className="lab-table-scenario">
          <strong>{result.scenarioName || result.scenarioId}</strong>
          <span>{result.endpoint}</span>
        </div>
      </td>
      <td>{result.ip || 'N/A'}</td>
      <td>{result.status || 0}</td>
      <td>
        <span className={`lab-outcome ${outcomeClass}`}>
          {result.outcome || 'unknown'}
        </span>
      </td>
      <td>
        <span className={`lab-validation ${validationPassed ? 'passed' : 'failed'}`}>
          {getValidationLabel(result)}
        </span>
      </td>
      <td>{result.expectedDetection || 'N/A'}</td>
      <td>{result.incident?.attackType || 'N/A'}</td>
      <td>{result.incident?.score ?? 'N/A'}</td>
      <td>{result.latencyMs ?? 0} ms</td>
    </tr>
  );
}

function AttackSimulator() {
  const [lab, setLab] = useState(null);
  const [scenarios, setScenarios] = useState([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState('sql-injection');

  const [payloadLimit, setPayloadLimit] = useState(2);
  const [delayMs, setDelayMs] = useState(100);
  const [ipMode, setIpMode] = useState('auto');

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [runMode, setRunMode] = useState('');
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const selectedScenario = useMemo(() => {
    return scenarios.find(scenario => scenario.id === selectedScenarioId) || scenarios[0] || null;
  }, [scenarios, selectedScenarioId]);

  const samplePayloads = useMemo(() => {
    const labScenario = lab?.scenarios?.find(scenario => scenario.id === selectedScenarioId);
    return labScenario?.samplePayloads || [];
  }, [lab, selectedScenarioId]);

  const visibleResults = useMemo(() => {
    return result?.results || [];
  }, [result]);

  const byScenario = useMemo(() => {
    return result?.summary?.byScenario || [];
  }, [result]);

  const loadLab = async () => {
    try {
      setLoading(true);
      setError('');

      const [scenarioResponse, labResponse] = await Promise.all([
        api.simulator.getScenarios(),
        api.simulator.getLab()
      ]);

      const scenarioList = scenarioResponse?.scenarios || [];

      setScenarios(scenarioList);
      setLab(labResponse);

      if (scenarioList.length > 0 && !scenarioList.some(item => item.id === selectedScenarioId)) {
        setSelectedScenarioId(scenarioList[0].id);
      }
    } catch (requestError) {
      console.error('Could not load simulator lab:', requestError);
      setError(requestError.message || 'Could not load simulator lab.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLab();
  }, []);

  const buildRunOptions = () => {
    const options = {
      delayMs: Number(delayMs || 0)
    };

    if (ipMode === 'reuse') {
      options.reuseIp = true;
    }

    if (ipMode === 'fresh') {
      options.reuseIp = false;
    }

    return options;
  };

  const runSelectedScenario = async () => {
    if (!selectedScenario) {
      return;
    }

    try {
      setRunning(true);
      setRunMode('scenario');
      setError('');
      setResult(null);

      const response = await api.simulator.runScenario({
        scenarioId: selectedScenario.id,
        iterations: Number(payloadLimit || 1),
        ...buildRunOptions()
      });

      setResult(response);
    } catch (requestError) {
      console.error('Scenario run failed:', requestError);
      setError(requestError.message || 'Scenario run failed.');
    } finally {
      setRunning(false);
      setRunMode('');
    }
  };

  const runOnePayload = async () => {
    if (!selectedScenario) {
      return;
    }

    try {
      setRunning(true);
      setRunMode('single');
      setError('');
      setResult(null);

      const response = await api.simulator.runScenario({
        scenarioId: selectedScenario.id,
        payloadIndex: 0,
        ...buildRunOptions()
      });

      setResult(response);
    } catch (requestError) {
      console.error('Single payload run failed:', requestError);
      setError(requestError.message || 'Single payload run failed.');
    } finally {
      setRunning(false);
      setRunMode('');
    }
  };

  const runFullLab = async () => {
    try {
      setRunning(true);
      setRunMode('full');
      setError('');
      setResult(null);

      const response = await api.simulator.runAll({
        payloadLimit: Number(payloadLimit || 1),
        delayMs: Number(delayMs || 0)
      });

      setResult(response);
    } catch (requestError) {
      console.error('Full lab run failed:', requestError);
      setError(requestError.message || 'Full lab run failed.');
    } finally {
      setRunning(false);
      setRunMode('');
    }
  };

  if (loading) {
    return (
      <div className="lab-page">
        <div className="lab-loading-card">
          <div className="lab-spinner" />
          <h2>Loading Security Validation...</h2>
          <p>Fetching scenarios, payload metadata, and simulator configuration.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="lab-page">
      <div className="lab-hero">
        <div>
          <span className="lab-eyebrow">Security Validation</span>
          <h2>Attack Simulator</h2>
          <p>
            Run controlled local attack simulations to validate detection rules,
            scoring, blocking, logging, and machine-learning features.
          </p>
        </div>

        <div className="lab-safety-card">
          <span>Safety Mode</span>
          <strong>{lab?.safety?.localOnly ? 'Local only' : 'Unknown'}</strong>
          <p>{lab?.safety?.intendedUse || 'Controlled defensive validation.'}</p>
        </div>
      </div>

      {error && (
        <div className="lab-error">
          {error}
        </div>
      )}

      <div className="lab-layout">
        <section className="lab-panel lab-scenarios-panel">
          <div className="lab-panel-header">
            <div>
              <h3>Attack Scenarios</h3>
              <p>Select a validation scenario.</p>
            </div>

            <button
              className="lab-small-btn"
              type="button"
              onClick={loadLab}
              disabled={running}
            >
              Refresh
            </button>
          </div>

          <div className="lab-scenario-grid">
            {scenarios.map(scenario => (
              <ScenarioCard
                key={scenario.id}
                scenario={scenario}
                selected={scenario.id === selectedScenarioId}
                onClick={() => setSelectedScenarioId(scenario.id)}
              />
            ))}
          </div>
        </section>

        <aside className="lab-panel lab-control-panel">
          <div className="lab-panel-header">
            <div>
              <h3>Run Controls</h3>
              <p>Configure and launch tests.</p>
            </div>
          </div>

          {selectedScenario && (
            <div className="lab-selected-card">
              <div className="lab-selected-icon">
                {getScenarioIcon(selectedScenario.id)}
              </div>

              <div>
                <h4>{selectedScenario.name}</h4>
                <p>{selectedScenario.securityValue}</p>
              </div>
            </div>
          )}

          <div className="lab-form">
            <label>
              Scenario
              <select
                value={selectedScenarioId}
                onChange={(event) => setSelectedScenarioId(event.target.value)}
                disabled={running}
              >
                {scenarios.map(scenario => (
                  <option key={scenario.id} value={scenario.id}>
                    {scenario.name}
                  </option>
                ))}
              </select>
            </label>

            <label>
              Payload limit
              <input
                type="number"
                min="1"
                max="10"
                value={payloadLimit}
                onChange={(event) => setPayloadLimit(event.target.value)}
                disabled={running}
              />
            </label>

            <label>
              Delay between payloads
              <input
                type="number"
                min="0"
                max="2000"
                value={delayMs}
                onChange={(event) => setDelayMs(event.target.value)}
                disabled={running}
              />
              <small>Milliseconds</small>
            </label>

            <label>
              Attacker IP mode
              <select
                value={ipMode}
                onChange={(event) => setIpMode(event.target.value)}
                disabled={running}
              >
                <option value="auto">Auto per scenario</option>
                <option value="fresh">Fresh IP per payload</option>
                <option value="reuse">Reuse same IP</option>
              </select>
            </label>
          </div>

          <div className="lab-sample-box">
            <h4>Sample Payloads</h4>

            {samplePayloads.length === 0 ? (
              <p>No sample payloads available.</p>
            ) : (
              samplePayloads.map((payload, index) => (
                <code key={`${selectedScenarioId}-${index}`}>
                  {payload}
                </code>
              ))
            )}
          </div>

          <div className="lab-actions">
            <button
              type="button"
              className="lab-primary-btn"
              onClick={runSelectedScenario}
              disabled={running || !selectedScenario}
            >
              {running && runMode === 'scenario' ? 'Running...' : 'Run Selected Scenario'}
            </button>

            <button
              type="button"
              className="lab-secondary-btn"
              onClick={runOnePayload}
              disabled={running || !selectedScenario}
            >
              {running && runMode === 'single' ? 'Testing...' : 'Run One Payload'}
            </button>

            <button
              type="button"
              className="lab-danger-btn"
              onClick={runFullLab}
              disabled={running}
            >
              {running && runMode === 'full' ? 'Running Full Validation...' : 'Run Full Validation'}
            </button>
          </div>
        </aside>
      </div>

      {result && (
        <section className="lab-panel lab-results-panel">
          <div className="lab-panel-header">
            <div>
              <h3>Validation Results</h3>
              <p>
                Run ID: <code>{result.runId}</code>
              </p>
            </div>

            <div className="lab-result-status">
              <span className={result.summary?.failed > 0 ? 'failed' : 'passed'}>
                {result.summary?.failed > 0 ? 'Needs review' : 'All checks passed'}
              </span>
            </div>
          </div>

          <div className="lab-summary-grid">
            <SummaryCard
              label="Total Tests"
              value={formatNumber(result.summary?.total)}
              subtext={`${formatNumber(result.scenarioCount || 1)} scenario(s)`}
              tone="cyan"
            />

            <SummaryCard
              label="Detected"
              value={formatNumber(result.summary?.detected)}
              subtext={formatPercent(result.summary?.detectionRate)}
              tone="green"
            />

            <SummaryCard
              label="Blocked"
              value={formatNumber(result.summary?.blocked)}
              subtext={formatPercent(result.summary?.blockRate)}
              tone="red"
            />

            <SummaryCard
              label="Passed"
              value={formatNumber(result.summary?.passed)}
              subtext={formatPercent(result.summary?.validationPassRate)}
              tone="purple"
            />

            <SummaryCard
              label="Failed"
              value={formatNumber(result.summary?.failed)}
              subtext="validation failures"
              tone="orange"
            />

            <SummaryCard
              label="Avg Latency"
              value={`${formatNumber(result.summary?.averageLatencyMs)} ms`}
              subtext="backend response"
              tone="blue"
            />
          </div>

          {byScenario.length > 0 && (
            <div className="lab-by-scenario">
              <h4>Scenario Summary</h4>

              <div className="lab-by-scenario-grid">
                {byScenario.map(item => (
                  <div className="lab-by-scenario-card" key={item.scenarioId}>
                    <strong>{item.scenarioName}</strong>

                    <div>
                      <span>Total</span>
                      <b>{item.total}</b>
                    </div>

                    <div>
                      <span>Detected</span>
                      <b>{item.detected}</b>
                    </div>

                    <div>
                      <span>Blocked</span>
                      <b>{item.blocked}</b>
                    </div>

                    <div>
                      <span>Passed</span>
                      <b>{item.passed}</b>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="lab-table-wrap">
            <table className="lab-results-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Scenario</th>
                  <th>IP</th>
                  <th>Status</th>
                  <th>Outcome</th>
                  <th>Validation</th>
                  <th>Expected</th>
                  <th>Incident</th>
                  <th>Score</th>
                  <th>Latency</th>
                </tr>
              </thead>

              <tbody>
                {visibleResults.map((item, index) => (
                  <ResultRow
                    key={`${item.scenarioId}-${item.id}-${index}`}
                    result={item}
                    index={index}
                  />
                ))}
              </tbody>
            </table>
          </div>

          {visibleResults.length === 0 && (
            <div className="lab-empty">
              No result rows returned.
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export default AttackSimulator;