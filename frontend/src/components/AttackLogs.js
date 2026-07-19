import React, { useEffect, useMemo, useState } from 'react';

import api, { apiClient } from '../services/api';
import { socket } from '../services/socket';

import './AttackLogs.css';

const WORKFLOW_STATUS_OPTIONS = [
  {
    value: 'open',
    label: 'Open'
  },
  {
    value: 'investigating',
    label: 'Investigating'
  },
  {
    value: 'resolved',
    label: 'Resolved'
  },
  {
    value: 'false_positive',
    label: 'False Positive'
  },
  {
    value: 'ignored',
    label: 'Ignored'
  }
];

const ACTION_FILTER_OPTIONS = [
  {
    value: 'all',
    label: 'All actions'
  },
  {
    value: 'alert',
    label: 'Alert'
  },
  {
    value: 'log_only',
    label: 'Log only'
  },
  {
    value: 'block_request',
    label: 'Block request'
  },
  {
    value: 'block_ip',
    label: 'Block IP'
  },
  {
    value: 'csrf_block',
    label: 'CSRF block'
  }
];

function isObject(value) {
  return value !== null && typeof value === 'object';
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

function getId(log) {
  return String(
    log?._id ||
    log?.id ||
    log?.requestId ||
    log?.incidentId ||
    ''
  );
}

function getIp(log) {
  return toInlineText(
    log?.ip ||
    log?.ipAddress ||
    log?.sourceIp ||
    log?.clientIp ||
    'unknown'
  );
}

function getEndpoint(log) {
  return toInlineText(
    log?.endpoint ||
    log?.path ||
    log?.url ||
    log?.originalUrl ||
    log?.request?.url ||
    'unknown'
  );
}

function getAttackType(log) {
  if (Array.isArray(log?.attackTypes) && log.attackTypes.length > 0) {
    return log.attackTypes.map(item => toInlineText(item)).join(', ');
  }

  return toInlineText(
    log?.attackType ||
    log?.type ||
    log?.category ||
    'Unknown'
  );
}

function getSeverity(log) {
  return String(log?.severity || log?.riskLevel || 'medium').toLowerCase();
}

function getScore(log) {
  const value =
    log?.riskScore ??
    log?.score ??
    log?.finalScore ??
    log?.mlProbability ??
    0;

  const numberValue = Number(value);

  if (Number.isNaN(numberValue)) {
    return 0;
  }

  if (numberValue <= 1 && numberValue > 0) {
    return Math.round(numberValue * 100);
  }

  return Math.round(numberValue);
}

function getAction(log) {
  return toInlineText(
    log?.actionTaken ||
    log?.effectiveAction ||
    log?.action ||
    'log_only'
  ).toLowerCase();
}

function getTimestamp(log) {
  return log?.timestamp ||
    log?.createdAt ||
    log?.detectedAt ||
    log?.time ||
    null;
}

function getMlPercent(log) {
  const value = Number(log?.mlProbability || 0);

  if (!Number.isFinite(value) || value <= 0) {
    return '0%';
  }

  if (value <= 1) {
    return `${Math.round(value * 100)}%`;
  }

  return `${Math.round(value)}%`;
}

function extractLogs(payload) {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (Array.isArray(payload?.data)) {
    return payload.data;
  }

  if (Array.isArray(payload?.logs)) {
    return payload.logs;
  }

  if (Array.isArray(payload?.incidents)) {
    return payload.incidents;
  }

  if (Array.isArray(payload?.items)) {
    return payload.items;
  }

  if (Array.isArray(payload?.results)) {
    return payload.results;
  }

  return [];
}

function normalizeLog(log) {
  return {
    ...log,
    _displayId: getId(log),
    _displayIp: getIp(log),
    _displayEndpoint: getEndpoint(log),
    _displayAttackType: getAttackType(log),
    _displaySeverity: getSeverity(log),
    _displayScore: getScore(log),
    _displayAction: getAction(log),
    _displayTimestamp: getTimestamp(log)
  };
}

function getStatusLabel(status) {
  const match = WORKFLOW_STATUS_OPTIONS.find(item => item.value === status);

  return match?.label || 'Open';
}

function getStatusClass(status) {
  return String(status || 'open').replace(/_/g, '-');
}

function getActionLabel(action) {
  return String(action || 'log_only')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, letter => letter.toUpperCase());
}

function getPayloadDisplay(log) {
  if (!log) {
    return 'No payload stored.';
  }

  const candidates = [
    log.payload,
    log.request,
    log.requestData,
    log.body,
    log.query,
    log.params,
    log.headers,
    log.normalizedPayload,
    log.rawPayload,
    log.rawPreview,
    log.normalizedPreview
  ];

  const found = candidates.find(value => {
    if (value === undefined || value === null) {
      return false;
    }

    if (typeof value === 'string') {
      return value.trim().length > 0;
    }

    if (isObject(value)) {
      return Object.keys(value).length > 0;
    }

    return true;
  });

  return toBlockText(found, 'No payload stored.');
}

function getExplanation(log) {
  if (!log || !isObject(log.explanation)) {
    return null;
  }

  return log.explanation;
}

function getPrimaryEvidence(log) {
  const explanation = getExplanation(log);

  if (Array.isArray(explanation?.primaryEvidence) && explanation.primaryEvidence.length > 0) {
    return explanation.primaryEvidence;
  }

  return safeArray(log?.evidence).slice(0, 5);
}

function getRiskReasons(log) {
  const explanation = getExplanation(log);

  if (Array.isArray(explanation?.riskReasons) && explanation.riskReasons.length > 0) {
    return explanation.riskReasons;
  }

  return safeArray(log?.riskReasons);
}

function getOperatorSteps(log) {
  const explanation = getExplanation(log);

  if (Array.isArray(explanation?.operatorSteps) && explanation.operatorSteps.length > 0) {
    return explanation.operatorSteps;
  }

  return [];
}

function getRuleName(rule, index) {
  if (typeof rule === 'string') {
    return rule;
  }

  return toInlineText(
    rule?.id ||
    rule?.ruleId ||
    rule?.name ||
    `Rule ${index + 1}`
  );
}

function getRuleSummary(rule) {
  if (typeof rule === 'string') {
    return '';
  }

  return toInlineText(
    rule?.explanation?.summary ||
    rule?.description ||
    rule?.reason ||
    rule?.category ||
    ''
  );
}

function getRuleLocations(rule) {
  if (!isObject(rule)) {
    return [];
  }

  return safeArray(
    rule.matchedLocations ||
    rule.explanation?.matchedLocations ||
    []
  );
}

function getRuleVariants(rule) {
  if (!isObject(rule)) {
    return [];
  }

  return safeArray(
    rule.matchedVariants ||
    rule.explanation?.matchedVariants ||
    []
  );
}

function getRulePreviews(rule) {
  if (!isObject(rule)) {
    return [];
  }

  return safeArray(rule.matchedPreviews || []).slice(0, 4);
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`logs20-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Pill({ children, className = '' }) {
  return (
    <span className={`logs20-pill ${className}`}>
      {children}
    </span>
  );
}

function Chip({ children }) {
  return (
    <span className="logs20-chip">
      {children}
    </span>
  );
}

function DetailItem({ label, value }) {
  return (
    <div>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function EvidenceCard({ item, index }) {
  const source = toInlineText(item?.source || item?.evidenceType || 'evidence');
  const attackType = toInlineText(item?.attackType || item?.type || 'Security evidence');
  const summary = toInlineText(item?.summary || item?.description || 'Evidence collected for this incident.');
  const location = toInlineText(item?.location || item?.field || 'request');
  const previewValue = toInlineText(
    item?.matchedPreview ||
    item?.value ||
    item?.preview ||
    item?.raw ||
    '',
    ''
  );
  const variant = toInlineText(item?.normalizedVariant || item?.decodedFrom || '', '');

  return (
    <article className="logs20-evidence-card">
      <div className="logs20-evidence-card-top">
        <span>#{index + 1}</span>
        <Pill>{source}</Pill>
      </div>

      <h5>{attackType}</h5>
      <p>{summary}</p>

      <div className="logs20-evidence-meta">
        <div>
          <span>Location</span>
          <strong>{location}</strong>
        </div>

        {variant ? (
          <div>
            <span>Normalized by</span>
            <strong>{variant}</strong>
          </div>
        ) : null}
      </div>

      {previewValue ? (
        <pre className="logs20-evidence-preview">{previewValue}</pre>
      ) : null}
    </article>
  );
}

function RuleCard({ rule, index }) {
  const name = getRuleName(rule, index);
  const summary = getRuleSummary(rule);
  const locations = getRuleLocations(rule);
  const variants = getRuleVariants(rule);
  const previews = getRulePreviews(rule);

  return (
    <article className="logs20-rule-card">
      <div className="logs20-rule-card-top">
        <strong>{name}</strong>
        {isObject(rule) && rule.severity ? (
          <Pill className={`severity-${String(rule.severity).toLowerCase()}`}>
            {toInlineText(rule.severity)}
          </Pill>
        ) : null}
      </div>

      {summary ? <p>{summary}</p> : null}

      <div className="logs20-rule-meta">
        {isObject(rule) && rule.attackType ? (
          <Chip>{toInlineText(rule.attackType)}</Chip>
        ) : null}

        {isObject(rule) && rule.category ? (
          <Chip>{toInlineText(rule.category)}</Chip>
        ) : null}

        {isObject(rule) && rule.baseScore !== undefined ? (
          <Chip>Base score {toInlineText(rule.baseScore)}</Chip>
        ) : null}

        {isObject(rule) && rule.evidenceCount !== undefined ? (
          <Chip>{toInlineText(rule.evidenceCount)} evidence item(s)</Chip>
        ) : null}
      </div>

      {locations.length > 0 ? (
        <div className="logs20-mini-list">
          <span>Matched locations</span>
          <div>
            {locations.map(location => (
              <Chip key={toInlineText(location)}>{toInlineText(location)}</Chip>
            ))}
          </div>
        </div>
      ) : null}

      {variants.length > 0 ? (
        <div className="logs20-mini-list">
          <span>Normalization</span>
          <div>
            {variants.map(variant => (
              <Chip key={toInlineText(variant)}>{toInlineText(variant)}</Chip>
            ))}
          </div>
        </div>
      ) : null}

      {previews.length > 0 ? (
        <div className="logs20-rule-previews">
          {previews.map((preview, previewIndex) => (
            <pre key={`${toInlineText(preview)}-${previewIndex}`}>{toInlineText(preview)}</pre>
          ))}
        </div>
      ) : null}
    </article>
  );
}

function ExplanationPanel({ log }) {
  const explanation = getExplanation(log);

  if (!explanation) {
    return (
      <div className="logs20-explanation-card">
        <span className="logs20-eyebrow">Investigation Summary</span>
        <h4>{toInlineText(log?._displayAttackType)}</h4>
        <p>
          This incident was recorded before the expanded explanation data was available.
          Review the evidence, matched rules, and payload details below.
        </p>
      </div>
    );
  }

  return (
    <div className="logs20-explanation-card">
      <span className="logs20-eyebrow">Investigation Summary</span>
      <h4>{toInlineText(explanation.headline || log._displayAttackType)}</h4>

      <p>{toInlineText(explanation.detectionSummary || explanation.actionExplanation || log.recommendation)}</p>

      {explanation.actionExplanation ? (
        <div className="logs20-action-explanation">
          {toInlineText(explanation.actionExplanation)}
        </div>
      ) : null}

      <div className="logs20-explanation-metrics">
        <DetailItem label="Risk score" value={toInlineText(explanation.riskScore ?? log._displayScore)} />
        <DetailItem label="Severity" value={toInlineText(explanation.severity || log._displaySeverity)} />
        <DetailItem label="Rule matches" value={toInlineText(explanation.ruleCount ?? safeArray(log.matchedRules).length)} />
        <DetailItem label="Behavior findings" value={toInlineText(explanation.behaviorCount ?? safeArray(log.behaviorFindings).length)} />
        <DetailItem label="ML probability" value={getMlPercent(log)} />
      </div>
    </div>
  );
}

function AttackLogs() {
  const [logs, setLogs] = useState([]);
  const [workflowMap, setWorkflowMap] = useState({});
  const [selectedId, setSelectedId] = useState('');
  const [noteText, setNoteText] = useState('');

  const [filters, setFilters] = useState({
    search: '',
    severity: 'all',
    action: 'all',
    workflowStatus: 'all'
  });

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const [loading, setLoading] = useState(true);
  const [workflowSaving, setWorkflowSaving] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const selectedLog = useMemo(() => {
    return logs.find(log => log._displayId === selectedId) || null;
  }, [logs, selectedId]);

  const selectedWorkflow = selectedId
    ? workflowMap[selectedId] || { status: 'open', analystNotes: [] }
    : null;

  const loadWorkflowForLogs = async (nextLogs) => {
    const ids = nextLogs
      .map(log => log._displayId)
      .filter(Boolean);

    if (ids.length === 0) {
      setWorkflowMap({});
      return;
    }

    try {
      const response = await apiClient.get('/workflow/incidents', {
        params: {
          ids: ids.join(',')
        }
      });

      setWorkflowMap(response.data?.workflows || {});
    } catch (requestError) {
      console.error('Could not load incident workflows:', requestError);
      setWorkflowMap({});
    }
  };

  const loadLogs = async ({ silent = false } = {}) => {
    try {
      if (!silent) {
        setLoading(true);
      }

      setError('');

      let response;

      try {
        response = await api.security.getLogs({
          limit: 250,
          sort: '-timestamp'
        });
      } catch (apiError) {
        const fallback = await apiClient.get('/security/logs', {
          params: {
            limit: 250
          }
        });

        response = fallback.data;
      }

      const normalized = extractLogs(response)
        .map(normalizeLog)
        .filter(log => log._displayId)
        .sort((a, b) => {
          const dateA = new Date(a._displayTimestamp || 0).getTime();
          const dateB = new Date(b._displayTimestamp || 0).getTime();
          return dateB - dateA;
        });

      setLogs(normalized);

      if (!selectedId && normalized.length > 0) {
        setSelectedId(normalized[0]._displayId);
      }

      await loadWorkflowForLogs(normalized);
    } catch (requestError) {
      console.error('Could not load incidents:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load incidents.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLogs();
  }, []);

  useEffect(() => {
    setNoteText('');
  }, [selectedId]);

  useEffect(() => {
    if (!socket || typeof socket.on !== 'function') {
      return undefined;
    }

    const handleNewIncident = () => {
      loadLogs({ silent: true });
    };

    socket.on('attack-detected', handleNewIncident);
    socket.on('new-alert', handleNewIncident);

    return () => {
      socket.off('attack-detected', handleNewIncident);
      socket.off('new-alert', handleNewIncident);
    };
  }, []);

  const filteredLogs = useMemo(() => {
    const search = filters.search.trim().toLowerCase();

    return logs.filter(log => {
      const workflow = workflowMap[log._displayId] || { status: 'open' };
      const workflowStatus = workflow.status || 'open';

      if (filters.severity !== 'all' && log._displaySeverity !== filters.severity) {
        return false;
      }

      if (filters.action !== 'all' && String(log._displayAction).toLowerCase() !== filters.action) {
        return false;
      }

      if (filters.workflowStatus !== 'all' && workflowStatus !== filters.workflowStatus) {
        return false;
      }

      if (!search) {
        return true;
      }

      const explanation = getExplanation(log);

      const haystack = [
        log._displayId,
        log._displayIp,
        log._displayEndpoint,
        log._displayAttackType,
        log._displaySeverity,
        log._displayAction,
        log.payload,
        log.userAgent,
        log.method,
        log.request,
        log.requestData,
        log.evidence,
        log.matchedRules,
        explanation?.headline,
        explanation?.detectionSummary,
        explanation?.operatorSteps,
        explanation?.riskReasons
      ]
        .map(item => toInlineText(item, ''))
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return haystack.includes(search);
    });
  }, [logs, workflowMap, filters]);

  const stats = useMemo(() => {
    const total = logs.length;
    let open = 0;
    let investigating = 0;
    let resolved = 0;
    let falsePositive = 0;
    let ignored = 0;

    logs.forEach(log => {
      const status = workflowMap[log._displayId]?.status || 'open';

      if (status === 'open') open += 1;
      if (status === 'investigating') investigating += 1;
      if (status === 'resolved') resolved += 1;
      if (status === 'false_positive') falsePositive += 1;
      if (status === 'ignored') ignored += 1;
    });

    return {
      total,
      open,
      investigating,
      resolved,
      falsePositive,
      ignored
    };
  }, [logs, workflowMap]);

  const totalPages = Math.max(Math.ceil(filteredLogs.length / pageSize), 1);

  useEffect(() => {
    setPage(1);
  }, [filters, pageSize]);

  useEffect(() => {
    if (page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages]);

  const visibleLogs = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredLogs.slice(start, start + pageSize);
  }, [filteredLogs, page, pageSize]);

  const updateFilter = (key, value) => {
    setFilters(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const refreshSelectedWorkflow = (workflow) => {
    setWorkflowMap(prev => ({
      ...prev,
      [workflow.incidentId]: workflow
    }));
  };

  const updateStatus = async (status) => {
    if (!selectedId) {
      return;
    }

    try {
      setWorkflowSaving(true);
      setError('');
      setMessage('');

      const noteByStatus = {
        investigating: 'Incident moved to investigation.',
        resolved: 'Incident reviewed and marked as resolved.',
        false_positive: 'Incident reviewed and marked as false positive.',
        ignored: 'Incident ignored by analyst.',
        open: 'Incident reopened.'
      };

      const response = await apiClient.put(`/workflow/incidents/${encodeURIComponent(selectedId)}/status`, {
        status,
        note: noteByStatus[status] || ''
      });

      refreshSelectedWorkflow(response.data.workflow);
      setMessage(`Incident marked as ${getStatusLabel(status)}.`);
    } catch (requestError) {
      console.error('Could not update incident status:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not update incident status.'
      );
    } finally {
      setWorkflowSaving(false);
    }
  };

  const addNote = async () => {
    if (!selectedId || !noteText.trim()) {
      return;
    }

    try {
      setWorkflowSaving(true);
      setError('');
      setMessage('');

      const response = await apiClient.post(`/workflow/incidents/${encodeURIComponent(selectedId)}/notes`, {
        note: noteText.trim()
      });

      refreshSelectedWorkflow(response.data.workflow);
      setNoteText('');
      setMessage('Analyst note added.');
    } catch (requestError) {
      console.error('Could not add note:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not add analyst note.'
      );
    } finally {
      setWorkflowSaving(false);
    }
  };

  const copyIncidentJson = async () => {
    if (!selectedLog) {
      return;
    }

    const payload = {
      incident: selectedLog,
      workflow: selectedWorkflow
    };

    try {
      await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
      setMessage('Incident JSON copied to clipboard.');
    } catch (clipboardError) {
      setError('Could not copy incident JSON.');
    }
  };

  const pageStart = filteredLogs.length === 0 ? 0 : (page - 1) * pageSize + 1;
  const pageEnd = Math.min(page * pageSize, filteredLogs.length);

  if (loading) {
    return (
      <div className="logs20-page">
        <div className="logs20-loading">
          <div className="logs20-spinner" />
          <h2>Loading incidents...</h2>
          <p>Fetching incident records and analyst workflow state.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="logs20-page">
      <section className="logs20-hero">
        <div>
          <span className="logs20-eyebrow">Incident Response</span>
          <h2>Incident Investigation</h2>
          <p>
            Review detected attacks, inspect matched evidence, follow operator steps,
            and keep analyst notes for each security incident.
          </p>
        </div>

        <div className="logs20-hero-actions">
          <button type="button" className="logs20-secondary-btn" onClick={() => loadLogs()}>
            Refresh
          </button>

          <button type="button" className="logs20-secondary-btn" onClick={copyIncidentJson} disabled={!selectedLog}>
            Copy Selected JSON
          </button>
        </div>
      </section>

      {message ? <div className="logs20-message">{message}</div> : null}
      {error ? <div className="logs20-error">{error}</div> : null}

      <section className="logs20-stat-grid">
        <StatCard label="Total Incidents" value={stats.total} subtext="loaded records" tone="cyan" />
        <StatCard label="Open" value={stats.open} subtext="waiting for review" tone="orange" />
        <StatCard label="Investigating" value={stats.investigating} subtext="active analyst work" tone="purple" />
        <StatCard label="Resolved" value={stats.resolved} subtext="closed incidents" tone="green" />
        <StatCard label="False Positive" value={stats.falsePositive} subtext="training feedback" tone="blue" />
      </section>

      <section className="logs20-filters">
        <input
          value={filters.search}
          onChange={(event) => updateFilter('search', event.target.value)}
          placeholder="Search IP, endpoint, payload, rule, explanation..."
        />

        <select
          value={filters.workflowStatus}
          onChange={(event) => updateFilter('workflowStatus', event.target.value)}
        >
          <option value="all">All workflow states</option>
          {WORKFLOW_STATUS_OPTIONS.map(status => (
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
          value={filters.action}
          onChange={(event) => updateFilter('action', event.target.value)}
        >
          {ACTION_FILTER_OPTIONS.map(action => (
            <option key={action.value} value={action.value}>
              {action.label}
            </option>
          ))}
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

      <div className="logs20-layout">
        <section className="logs20-panel logs20-table-panel">
          <div className="logs20-panel-header">
            <div>
              <h3>Incident Queue</h3>
              <p>
                Showing {pageStart}-{pageEnd} of {filteredLogs.length} incidents
              </p>
            </div>
          </div>

          <div className="logs20-table-wrap">
            <table className="logs20-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Type</th>
                  <th>Source</th>
                  <th>Endpoint</th>
                  <th>Score</th>
                  <th>Action</th>
                  <th>Time</th>
                </tr>
              </thead>

              <tbody>
                {visibleLogs.map(log => {
                  const workflow = workflowMap[log._displayId] || { status: 'open' };
                  const selected = selectedId === log._displayId;

                  return (
                    <tr
                      key={log._displayId}
                      className={selected ? 'selected' : ''}
                      onClick={() => setSelectedId(log._displayId)}
                    >
                      <td>
                        <Pill className={`status-${getStatusClass(workflow.status)}`}>
                          {getStatusLabel(workflow.status)}
                        </Pill>
                      </td>

                      <td>
                        <Pill className={`severity-${log._displaySeverity}`}>
                          {toInlineText(log._displaySeverity)}
                        </Pill>
                      </td>

                      <td>{toInlineText(log._displayAttackType)}</td>
                      <td><strong>{toInlineText(log._displayIp)}</strong></td>
                      <td className="logs20-endpoint-cell">{toInlineText(log._displayEndpoint)}</td>
                      <td>{toInlineText(log._displayScore)}</td>
                      <td>{getActionLabel(log._displayAction)}</td>
                      <td>{formatDate(log._displayTimestamp)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {visibleLogs.length === 0 ? (
              <div className="logs20-empty">
                No incidents match the current filters.
              </div>
            ) : null}
          </div>

          <div className="logs20-pagination">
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

        <aside className="logs20-panel logs20-detail-panel">
          {!selectedLog ? (
            <div className="logs20-empty">
              Select an incident to review details.
            </div>
          ) : (
            <>
              <div className="logs20-detail-header">
                <div>
                  <span className="logs20-eyebrow">Selected Incident</span>
                  <h3>{toInlineText(selectedLog._displayAttackType)}</h3>
                  <p>{toInlineText(selectedLog._displayId)}</p>
                </div>

                <Pill className={`status-${getStatusClass(selectedWorkflow?.status)}`}>
                  {getStatusLabel(selectedWorkflow?.status)}
                </Pill>
              </div>

              <div className="logs20-action-grid">
                <button
                  type="button"
                  onClick={() => updateStatus('open')}
                  disabled={workflowSaving}
                >
                  Reopen
                </button>

                <button
                  type="button"
                  onClick={() => updateStatus('investigating')}
                  disabled={workflowSaving}
                >
                  Investigating
                </button>

                <button
                  type="button"
                  onClick={() => updateStatus('resolved')}
                  disabled={workflowSaving}
                >
                  Resolved
                </button>

                <button
                  type="button"
                  onClick={() => updateStatus('false_positive')}
                  disabled={workflowSaving}
                >
                  False Positive
                </button>

                <button
                  type="button"
                  onClick={() => updateStatus('ignored')}
                  disabled={workflowSaving}
                >
                  Ignore
                </button>
              </div>

              <div className="logs20-detail-grid">
                <DetailItem label="Source IP" value={toInlineText(selectedLog._displayIp)} />
                <DetailItem label="Endpoint" value={toInlineText(selectedLog._displayEndpoint)} />
                <DetailItem label="Method" value={toInlineText(selectedLog.method)} />
                <DetailItem label="Risk Score" value={toInlineText(selectedLog._displayScore)} />
                <DetailItem label="Action" value={getActionLabel(selectedLog._displayAction)} />
                <DetailItem label="Detected" value={formatDate(selectedLog._displayTimestamp)} />
              </div>

              <ExplanationPanel log={selectedLog} />

              <div className="logs20-section">
                <div className="logs20-section-title">
                  <h4>Primary Evidence</h4>
                  <span>{getPrimaryEvidence(selectedLog).length} item(s)</span>
                </div>

                {getPrimaryEvidence(selectedLog).length > 0 ? (
                  <div className="logs20-evidence-grid">
                    {getPrimaryEvidence(selectedLog).map((item, index) => (
                      <EvidenceCard
                        key={`${toInlineText(item?.ruleId || item?.findingId || item?.summary || item)}-${index}`}
                        item={item}
                        index={index}
                      />
                    ))}
                  </div>
                ) : (
                  <p>No evidence details stored for this incident.</p>
                )}
              </div>

              <div className="logs20-section">
                <div className="logs20-section-title">
                  <h4>Matched Rules</h4>
                  <span>{safeArray(selectedLog.matchedRules).length} rule(s)</span>
                </div>

                {safeArray(selectedLog.matchedRules).length > 0 ? (
                  <div className="logs20-rule-grid">
                    {safeArray(selectedLog.matchedRules).map((rule, index) => (
                      <RuleCard
                        key={`${getRuleName(rule, index)}-${index}`}
                        rule={rule}
                        index={index}
                      />
                    ))}
                  </div>
                ) : (
                  <p>No matched rules listed.</p>
                )}
              </div>

              <div className="logs20-section">
                <div className="logs20-section-title">
                  <h4>Risk Reasons</h4>
                  <span>{getRiskReasons(selectedLog).length} reason(s)</span>
                </div>

                {getRiskReasons(selectedLog).length > 0 ? (
                  <ul className="logs20-risk-list">
                    {getRiskReasons(selectedLog).map((reason, index) => (
                      <li key={`${toInlineText(reason)}-${index}`}>
                        {toInlineText(reason)}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p>No risk reasons stored for this incident.</p>
                )}
              </div>

              <div className="logs20-section">
                <div className="logs20-section-title">
                  <h4>Operator Steps</h4>
                  <span>{getOperatorSteps(selectedLog).length} step(s)</span>
                </div>

                {getOperatorSteps(selectedLog).length > 0 ? (
                  <ol className="logs20-steps">
                    {getOperatorSteps(selectedLog).map((step, index) => (
                      <li key={`${toInlineText(step)}-${index}`}>
                        {toInlineText(step)}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p>Review the evidence, confirm whether the request is malicious, and update the workflow status.</p>
                )}
              </div>

              {selectedLog.recommendation ? (
                <div className="logs20-section logs20-recommendation">
                  <h4>Recommendation</h4>
                  <p>{toInlineText(selectedLog.recommendation)}</p>
                </div>
              ) : null}

              <div className="logs20-section">
                <h4>Payload / Request Data</h4>
                <pre className="logs20-payload-pre">{getPayloadDisplay(selectedLog)}</pre>
              </div>

              <div className="logs20-section">
                <h4>Analyst Note</h4>

                <textarea
                  value={noteText}
                  onChange={(event) => setNoteText(event.target.value)}
                  placeholder="Write what you found, why it is malicious, or why it is a false positive..."
                  rows={4}
                />

                <button
                  type="button"
                  className="logs20-primary-btn"
                  onClick={addNote}
                  disabled={workflowSaving || !noteText.trim()}
                >
                  {workflowSaving ? 'Saving...' : 'Add Note'}
                </button>
              </div>

              <div className="logs20-section">
                <h4>Note History</h4>

                {selectedWorkflow?.analystNotes?.length > 0 ? (
                  <div className="logs20-notes">
                    {selectedWorkflow.analystNotes.map(note => (
                      <div key={note.id} className="logs20-note">
                        <p>{toInlineText(note.text)}</p>
                        <span>
                          {toInlineText(note.createdBy)} · {formatDate(note.createdAt)}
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

export default AttackLogs;