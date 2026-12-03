const express = require('express');

const router = express.Router();

const AttackLog = require('../models/AttackLog');
const BlockedIP = require('../models/BlockedIP');
const WhitelistedIP = require('../models/WhitelistedIP');
const Alert = require('../models/Alert');
const AttackSignature = require('../models/AttackSignature');

const learningModelService = require('../services/learningModel');

const {
  blockIP,
  unblockIP,
  whitelistIP,
  unwhitelistIP,
  loadBlockedIPs,
  getIPCacheSnapshot
} = require('../middleware/ipBlocker');

const { createCsrfToken } = require('../middleware/csrfProtection');
const { sendAlert } = require('../middleware/alertService');
const { redactSensitiveText, redactSensitiveValue, redactUrl, redactEvidence, redactMatchedRules } = require('../security/redaction');

const {
  getDataSnapshot,
  resetData,
  save
} = require('../data/jsonStore');

const {
  attackRules,
  HONEYPOT_PATHS
} = require('../security/attackRules');

const MAX_LIMIT = 500;

const STATIC_EXACT_PATHS = [
  '/favicon.ico',
  '/robots.txt',
  '/manifest.json',
  '/asset-manifest.json',
  '/logo192.png',
  '/logo512.png'
];

const STATIC_PATH_PREFIXES = [
  '/static/',
  '/assets/',
  '/images/',
  '/img/',
  '/css/',
  '/js/'
];

function parseInteger(value, fallback, min = 0, max = Number.MAX_SAFE_INTEGER) {
  const parsed = Number.parseInt(value, 10);

  if (!Number.isFinite(parsed)) {
    return fallback;
  }

  return Math.min(Math.max(parsed, min), max);
}

function parseNumber(value, fallback, min = 0, max = Number.MAX_SAFE_INTEGER) {
  const parsed = Number(value);

  if (!Number.isFinite(parsed)) {
    return fallback;
  }

  return Math.min(Math.max(parsed, min), max);
}

function parseBoolean(value) {
  if (value === undefined || value === null || value === '') {
    return undefined;
  }

  if (value === true || value === 'true' || value === '1' || value === 'yes') {
    return true;
  }

  if (value === false || value === 'false' || value === '0' || value === 'no') {
    return false;
  }

  return undefined;
}

function escapeCsv(value) {
  if (value === undefined || value === null) {
    return '';
  }

  const text = typeof value === 'string' ? value : JSON.stringify(value);

  return `"${text.replace(/"/g, '""')}"`;
}

function escapeRegExp(value) {
  return String(value || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function sendError(res, error, status = 500) {
  return res.status(status).json({
    error: error.message || 'Unexpected server error'
  });
}

function isStaticBrowserEndpoint(endpoint) {
  const normalizedEndpoint = String(endpoint || '').toLowerCase();

  if (STATIC_EXACT_PATHS.includes(normalizedEndpoint)) {
    return true;
  }

  return STATIC_PATH_PREFIXES.some(prefix => normalizedEndpoint.startsWith(prefix));
}

function isStaticNoiseLog(log) {
  if (!isStaticBrowserEndpoint(log.endpoint)) {
    return false;
  }

  const hasMatchedRules = Array.isArray(log.matchedRules) && log.matchedRules.length > 0;
  const hasRuleEvidence = Array.isArray(log.evidence) && log.evidence.some(item => item.ruleId);

  if (hasMatchedRules || hasRuleEvidence) {
    return false;
  }

  const attackType = String(log.attackType || '').toLowerCase();

  return (
    attackType.includes('ml suspicious') ||
    attackType.includes('header anomaly') ||
    attackType.includes('suspicious request')
  );
}

function shouldExcludeNoise(queryParams) {
  const includeNoise = parseBoolean(queryParams.includeNoise);
  const excludeNoise = parseBoolean(queryParams.excludeNoise);

  if (includeNoise === true) {
    return false;
  }

  if (excludeNoise !== undefined) {
    return excludeNoise;
  }

  return true;
}

function getEffectiveAction(log) {
  if (log.actionTaken && log.actionTaken !== 'allow') {
    return log.actionTaken;
  }

  if (log.blocked === true) {
    if (log.ip && log.ip !== '127.0.0.1') {
      return 'blocked_legacy';
    }

    return 'blocked';
  }

  if (log.actionTaken === 'allow') {
    const hasFindings =
      (Array.isArray(log.matchedRules) && log.matchedRules.length > 0) ||
      (Array.isArray(log.behaviorFindings) && log.behaviorFindings.length > 0) ||
      (Array.isArray(log.evidence) && log.evidence.length > 0);

    return hasFindings ? 'log_only' : 'allow';
  }

  return log.actionTaken || 'log_only';
}

function getDateRangeQuery({ from, to }) {
  const range = {};

  if (from) {
    const fromDate = new Date(from);

    if (!Number.isNaN(fromDate.getTime())) {
      range.$gte = fromDate.toISOString();
    }
  }

  if (to) {
    const toDate = new Date(to);

    if (!Number.isNaN(toDate.getTime())) {
      range.$lte = toDate.toISOString();
    }
  }

  return Object.keys(range).length > 0 ? range : null;
}

function buildLogQuery(queryParams) {
  const query = {};

  if (queryParams.severity) {
    query.severity = queryParams.severity;
  }

  if (queryParams.attackType) {
    query.attackType = new RegExp(escapeRegExp(queryParams.attackType), 'i');
  }

  if (queryParams.ip) {
    query.ip = queryParams.ip;
  }

  if (queryParams.endpoint) {
    query.endpoint = new RegExp(escapeRegExp(queryParams.endpoint), 'i');
  }

  if (queryParams.method) {
    query.method = String(queryParams.method).toUpperCase();
  }

  const blocked = parseBoolean(queryParams.blocked);

  if (blocked !== undefined) {
    query.blocked = blocked;
  }

  if (queryParams.feedback) {
    if (queryParams.feedback === 'none') {
      query.feedback = null;
    } else {
      query.feedback = queryParams.feedback;
    }
  }

  const scoreRange = {};

  if (queryParams.minScore !== undefined) {
    scoreRange.$gte = parseNumber(queryParams.minScore, 0, 0, 100);
  }

  if (queryParams.maxScore !== undefined) {
    scoreRange.$lte = parseNumber(queryParams.maxScore, 100, 0, 100);
  }

  if (Object.keys(scoreRange).length > 0) {
    query.score = scoreRange;
  }

  const timestampRange = getDateRangeQuery({
    from: queryParams.from,
    to: queryParams.to
  });

  if (timestampRange) {
    query.timestamp = timestampRange;
  }

  return query;
}

function logMatchesRuleId(log, ruleId) {
  if (!ruleId) {
    return true;
  }

  const matchedRules = Array.isArray(log.matchedRules) ? log.matchedRules : [];
  const evidence = Array.isArray(log.evidence) ? log.evidence : [];

  return (
    matchedRules.some(rule => rule.id === ruleId) ||
    evidence.some(item => item.ruleId === ruleId)
  );
}

function logMatchesEffectiveAction(log, actionTaken) {
  if (!actionTaken) {
    return true;
  }

  return getEffectiveAction(log) === actionTaken;
}

function logMatchesSearch(log, search) {
  if (!search) {
    return true;
  }

  const lowerSearch = String(search).toLowerCase();

  const searchable = [
    log.requestId,
    log.ip,
    log.attackType,
    log.endpoint,
    log.method,
    log.userAgent,
    log.severity,
    log.actionTaken,
    log.recommendation,
    log.payload?.rawPreview,
    log.payload?.normalizedPreview,
    JSON.stringify(log.matchedRules || []),
    JSON.stringify(log.evidence || [])
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();

  return searchable.includes(lowerSearch);
}

function filterLogsPostQuery(logs, queryParams) {
  return logs.filter(log => {
    if (shouldExcludeNoise(queryParams) && isStaticNoiseLog(log)) {
      return false;
    }

    if (!logMatchesRuleId(log, queryParams.ruleId)) {
      return false;
    }

    if (!logMatchesEffectiveAction(log, queryParams.actionTaken)) {
      return false;
    }

    if (!logMatchesSearch(log, queryParams.search)) {
      return false;
    }

    return true;
  });
}

function getStatsLogs(logs) {
  return logs.filter(log => !isStaticNoiseLog(log));
}

function countBy(items, selector) {
  const counts = {};

  items.forEach(item => {
    const key = selector(item) || 'unknown';
    counts[key] = (counts[key] || 0) + 1;
  });

  return Object.entries(counts)
    .map(([key, count]) => ({
      _id: key,
      count
    }))
    .sort((a, b) => b.count - a.count);
}

function getBlockedCount(logs) {
  return logs.filter(log => log.blocked === true).length;
}

function getAverageScore(logs) {
  if (!logs.length) {
    return 0;
  }

  const sum = logs.reduce((total, log) => total + Number(log.score || 0), 0);
  return Number((sum / logs.length).toFixed(1));
}

function getFalsePositiveRate(falsePositiveCount, confirmedAttackCount) {
  const total = falsePositiveCount + confirmedAttackCount;

  if (total === 0) {
    return 0;
  }

  return Number(((falsePositiveCount / total) * 100).toFixed(1));
}

function getProtectionEfficiency(totalAttacks, blockedAttacks) {
  if (totalAttacks === 0) {
    return 0;
  }

  return Number(((blockedAttacks / totalAttacks) * 100).toFixed(1));
}

function getRecentWindowCount(logs, hours) {
  const cutoff = Date.now() - hours * 60 * 60 * 1000;

  return logs.filter(log => {
    const time = new Date(log.timestamp).getTime();
    return Number.isFinite(time) && time >= cutoff;
  }).length;
}

function buildHourlyTimeline(logs, hours = 24) {
  const now = new Date();
  const buckets = [];

  for (let i = hours - 1; i >= 0; i -= 1) {
    const date = new Date(now.getTime() - i * 60 * 60 * 1000);
    date.setMinutes(0, 0, 0);

    buckets.push({
      hour: date.toISOString(),
      count: 0,
      blocked: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0
    });
  }

  const bucketMap = new Map(buckets.map(bucket => [bucket.hour, bucket]));

  logs.forEach(log => {
    const time = new Date(log.timestamp);

    if (Number.isNaN(time.getTime())) {
      return;
    }

    time.setMinutes(0, 0, 0);

    const key = time.toISOString();
    const bucket = bucketMap.get(key);

    if (!bucket) {
      return;
    }

    bucket.count += 1;

    if (log.blocked) {
      bucket.blocked += 1;
    }

    const severity = log.severity || 'low';

    if (bucket[severity] !== undefined) {
      bucket[severity] += 1;
    }
  });

  return buckets;
}

function getTopItem(items) {
  if (!items.length) {
    return null;
  }

  return items[0];
}

function getUniqueRuleIds(logs) {
  const ids = new Set();

  logs.forEach(log => {
    (log.matchedRules || []).forEach(rule => {
      if (rule.id) {
        ids.add(rule.id);
      }
    });

    (log.evidence || []).forEach(item => {
      if (item.ruleId) {
        ids.add(item.ruleId);
      }
    });
  });

  return Array.from(ids);
}

function logMatchesAttackType(log, attackType) {
  const normalizedAttackType = String(attackType || '').toLowerCase();

  if (!normalizedAttackType) {
    return false;
  }

  if (String(log.attackType || '').toLowerCase().includes(normalizedAttackType)) {
    return true;
  }

  if ((log.attackTypes || []).some(item => String(item).toLowerCase() === normalizedAttackType)) {
    return true;
  }

  if ((log.matchedRules || []).some(rule => String(rule.attackType || '').toLowerCase() === normalizedAttackType)) {
    return true;
  }

  return false;
}

function buildDetectionMatrix(logs) {
  const cleanLogs = getStatsLogs(logs);
  const rulesByAttackType = {};

  attackRules.forEach(rule => {
    if (!rulesByAttackType[rule.attackType]) {
      rulesByAttackType[rule.attackType] = {
        attackType: rule.attackType,
        category: rule.category,
        ruleCount: 0,
        criticalRules: 0,
        highRules: 0,
        mediumRules: 0,
        lowRules: 0,
        detections: 0,
        blocked: 0,
        averageScore: 0,
        rules: []
      };
    }

    const row = rulesByAttackType[rule.attackType];

    row.ruleCount += 1;

    if (rule.severity === 'critical') row.criticalRules += 1;
    if (rule.severity === 'high') row.highRules += 1;
    if (rule.severity === 'medium') row.mediumRules += 1;
    if (rule.severity === 'low') row.lowRules += 1;

    row.rules.push({
      id: rule.id,
      severity: rule.severity,
      baseScore: rule.baseScore,
      description: rule.description
    });
  });

  Object.values(rulesByAttackType).forEach(row => {
    const relatedLogs = cleanLogs.filter(log => logMatchesAttackType(log, row.attackType));

    row.detections = relatedLogs.length;
    row.blocked = relatedLogs.filter(log => log.blocked).length;
    row.averageScore = getAverageScore(relatedLogs);
  });

  return Object.values(rulesByAttackType)
    .sort((a, b) => b.detections - a.detections || b.ruleCount - a.ruleCount);
}

function publicLog(log) {
  return {
    _id: log._id,
    requestId: log.requestId,
    ip: log.ip,
    attackType: log.attackType,
    endpoint: log.endpoint,
    method: log.method,
    userAgent: redactSensitiveText(log.userAgent || ''),
    payload: {
      ...redactSensitiveValue(log.payload || {}),
      url: redactUrl(log.payload?.url || '')
    },
    severity: log.severity,
    signature: log.signature,
    score: log.score,
    feedback: log.feedback,
    feedbackReason: redactSensitiveText(log.feedbackReason || ''),
    feedbackAt: log.feedbackAt,
    blocked: log.blocked,
    actionTaken: log.actionTaken,
    effectiveAction: getEffectiveAction(log),
    detectionSources: log.detectionSources,
    attackTypes: log.attackTypes,
    categories: log.categories,
    matchedRules: redactMatchedRules(log.matchedRules),
    behaviorFindings: redactSensitiveValue(log.behaviorFindings || []),
    evidence: redactEvidence(log.evidence),
    riskReasons: (log.riskReasons || []).map(redactSensitiveText),
    mlProbability: log.mlProbability,
    mlFeatures: log.mlFeatures,
    recommendation: log.recommendation,
    notes: redactSensitiveText(log.notes || ''),
    timestamp: log.timestamp
  };
}

function getModelSummary(model) {
  const weights = model.weights || {};
  const sortedWeights = Object.entries(weights)
    .map(([feature, weight]) => ({
      feature,
      weight
    }))
    .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));

  return {
    trainedAt: model.trainedAt,
    threshold: model.threshold,
    bias: model.bias,
    stats: model.stats || {},
    topWeights: sortedWeights.slice(0, 10),
    weights
  };
}

router.get('/logs', async (req, res) => {
  try {
    const limit = parseInteger(req.query.limit, 50, 1, MAX_LIMIT);
    const page = parseInteger(req.query.page, 1, 1, 100000);

    const query = buildLogQuery(req.query);

    const allMatchingLogs = await AttackLog.find(query)
      .sort({ timestamp: -1 });

    const filteredLogs = filterLogsPostQuery(allMatchingLogs, req.query);

    const total = filteredLogs.length;
    const start = (page - 1) * limit;
    const pagedLogs = filteredLogs.slice(start, start + limit);

    res.json({
      data: pagedLogs.map(publicLog),
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      },
      filters: {
        ...req.query,
        excludeNoise: shouldExcludeNoise(req.query)
      }
    });
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/logs/:id', async (req, res) => {
  try {
    const log = await AttackLog.findById(req.params.id);

    if (!log) {
      return res.status(404).json({ error: 'Attack log not found' });
    }

    return res.json(publicLog(log));
  } catch (error) {
    return sendError(res, error);
  }
});

router.get('/incidents/:id', async (req, res) => {
  try {
    const log = await AttackLog.findById(req.params.id);

    if (!log) {
      return res.status(404).json({ error: 'Incident not found' });
    }

    return res.json({
      incident: publicLog(log),
      explanation: {
        title: `${log.attackType} incident`,
        summary: `${log.attackType} was detected on ${log.method} ${log.endpoint} with risk score ${log.score}.`,
        actionTaken: getEffectiveAction(log),
        rawActionTaken: log.actionTaken || '',
        blocked: Boolean(log.blocked),
        recommendation: log.recommendation || 'Review this incident manually.',
        matchedRuleCount: (log.matchedRules || []).length,
        evidenceCount: (log.evidence || []).length,
        mlProbability: log.mlProbability || 0
      }
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.get('/recent', async (req, res) => {
  try {
    const limit = parseInteger(req.query.limit, 20, 1, 100);

    const recentLogs = await AttackLog.find()
      .sort({ timestamp: -1 });

    const filteredLogs = filterLogsPostQuery(recentLogs, req.query)
      .slice(0, limit);

    res.json(filteredLogs.map(publicLog));
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/stats', async (req, res) => {
  try {
    const allLogs = await AttackLog.find().sort({ timestamp: -1 });
    const logs = getStatsLogs(allLogs);

    const blockedIPCount = await BlockedIP.countDocuments({ isBlocked: true });
    const alertCount = await Alert.countDocuments();
    const signatureCount = await AttackSignature.countDocuments();

    const totalAttacks = logs.length;
    const blockedAttacks = getBlockedCount(logs);
    const recentAttacks = getRecentWindowCount(logs, 24);
    const lastHourAttacks = getRecentWindowCount(logs, 1);

    const attacksByType = countBy(logs, log => log.attackType);
    const attacksBySeverity = countBy(logs, log => log.severity);
    const attacksByAction = countBy(logs, log => getEffectiveAction(log));
    const attacksBySource = countBy(logs.flatMap(log => log.detectionSources || []), item => item);
    const topIPs = countBy(logs, log => log.ip).slice(0, 10);
    const topEndpoints = countBy(logs, log => log.endpoint).slice(0, 10);
    const topRules = countBy(
      logs.flatMap(log => log.matchedRules || []),
      rule => rule.id
    ).slice(0, 10);

    const falsePositiveCount = logs.filter(log => log.feedback === 'false_positive').length;
    const confirmedAttackCount = logs.filter(log => log.feedback === 'confirmed_attack').length;
    const unlabeledCount = logs.filter(log => !log.feedback).length;

    const learningModel = await learningModelService.getModel();

    const criticalCount = logs.filter(log => log.severity === 'critical').length;
    const highCount = logs.filter(log => log.severity === 'high').length;

    let securityStatus = 'Protected';

    if (criticalCount > 0 && lastHourAttacks > 0) {
      securityStatus = 'Critical Activity';
    } else if (highCount > 0 && recentAttacks > 0) {
      securityStatus = 'Elevated Activity';
    }

    res.json({
      summary: {
        securityStatus,
        totalAttacks,
        totalStoredLogs: allLogs.length,
        noiseFilteredLogs: allLogs.length - logs.length,
        blockedAttacks,
        blockedIPs: blockedIPCount,
        recentAttacks,
        lastHourAttacks,
        alertCount,
        signatureCount,
        averageScore: getAverageScore(logs),
        protectionEfficiency: getProtectionEfficiency(totalAttacks, blockedAttacks),
        uniqueAttackRulesTriggered: getUniqueRuleIds(logs).length,
        topAttackType: getTopItem(attacksByType),
        mostDangerousIP: getTopItem(topIPs),
        lastAttack: logs[0] ? publicLog(logs[0]) : null
      },
      totalAttacks,
      blockedIPs: blockedIPCount,
      recentAttacks,
      attacksByType,
      attacksBySeverity,
      attacksByAction,
      attacksBySource,
      topIPs,
      topEndpoints,
      topRules,
      timeline: buildHourlyTimeline(logs, 24),
      feedback: {
        falsePositiveCount,
        confirmedAttackCount,
        unlabeledCount,
        falsePositiveRate: getFalsePositiveRate(falsePositiveCount, confirmedAttackCount)
      },
      model: {
        trainedAt: learningModel.trainedAt,
        threshold: learningModel.threshold,
        labeledLogs: learningModel.stats?.labeledLogs || 0,
        positiveLogs: learningModel.stats?.positiveLogs || 0,
        negativeLogs: learningModel.stats?.negativeLogs || 0,
        topWeights: getModelSummary(learningModel).topWeights
      }
    });
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/system-health', async (req, res) => {
  try {
    const allLogs = await AttackLog.find().sort({ timestamp: -1 });
    const logs = getStatsLogs(allLogs);
    const blockedIPs = await BlockedIP.find({ isBlocked: true });
    const whitelist = await WhitelistedIP.find();
    const alerts = await Alert.find().sort({ timestamp: -1 }).limit(10);
    const model = await learningModelService.getModel();
    const cache = getIPCacheSnapshot();

    res.json({
      status: 'OK',
      app: 'SecureWatch',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
      memory: process.memoryUsage(),
      nodeVersion: process.version,
      environment: process.env.NODE_ENV || 'development',
      data: {
        totalLogs: logs.length,
        totalStoredLogs: allLogs.length,
        noiseFilteredLogs: allLogs.length - logs.length,
        blockedIPs: blockedIPs.length,
        whitelistedIPs: whitelist.length,
        recentAlerts: alerts.length,
        latestIncident: logs[0] ? publicLog(logs[0]) : null
      },
      cache: {
        blocked: cache.blocked.length,
        whitelisted: cache.whitelisted.length
      },
      model: {
        trainedAt: model.trainedAt,
        threshold: model.threshold,
        stats: model.stats || {}
      },
      rules: {
        totalRules: attackRules.length,
        honeypotPaths: HONEYPOT_PATHS.length
      }
    });
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/detection-matrix', async (req, res) => {
  try {
    const logs = await AttackLog.find();

    res.json({
      generatedAt: new Date().toISOString(),
      totalRules: attackRules.length,
      honeypotPaths: HONEYPOT_PATHS,
      matrix: buildDetectionMatrix(logs)
    });
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/blocked-ips', async (req, res) => {
  try {
    const blockedIPs = await BlockedIP.find({ isBlocked: true })
      .sort({ lastBlockedAt: -1 });

    res.json(blockedIPs);
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/whitelist', async (req, res) => {
  try {
    const whitelist = await WhitelistedIP.find()
      .sort({ addedAt: -1 });

    res.json(whitelist);
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/signatures', async (req, res) => {
  try {
    const limit = parseInteger(req.query.limit, 100, 1, MAX_LIMIT);

    const signatures = await AttackSignature.find()
      .sort({ count: -1, lastSeen: -1 })
      .limit(limit);

    res.json(signatures.map(signature => redactSensitiveValue(signature)));
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/signatures/:hash', async (req, res) => {
  try {
    const signature = await AttackSignature.findOne({ hash: req.params.hash });

    if (!signature) {
      return res.status(404).json({ error: 'Attack signature not found' });
    }

    const relatedLogs = await AttackLog.find({ signature: req.params.hash })
      .sort({ timestamp: -1 })
      .limit(50);

    return res.json({
      signature: redactSensitiveValue(signature),
      relatedLogs: relatedLogs.map(publicLog)
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.get('/alerts', async (req, res) => {
  try {
    const limit = parseInteger(req.query.limit, 100, 1, MAX_LIMIT);

    const alerts = await Alert.find()
      .sort({ timestamp: -1 })
      .limit(limit);

    res.json(alerts.map(alert => redactSensitiveValue(alert)));
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/csrf-token', (req, res) => {
  const token = createCsrfToken(req);

  res.json({
    csrfToken: token,
    expiresInSeconds: Number(process.env.CSRF_TOKEN_LIFETIME_MS || 15 * 60 * 1000) / 1000
  });
});

router.get('/model', async (req, res) => {
  try {
    const model = await learningModelService.getModel();

    res.json({
      model,
      summary: getModelSummary(model)
    });
  } catch (error) {
    sendError(res, error);
  }
});

router.get('/model/score-log/:id', async (req, res) => {
  try {
    const log = await AttackLog.findById(req.params.id);

    if (!log) {
      return res.status(404).json({ error: 'Attack log not found' });
    }

    if (typeof learningModelService.extractFeaturesFromLog !== 'function') {
      return res.status(400).json({
        error: 'Current learning model service does not expose extractFeaturesFromLog.'
      });
    }

    const model = await learningModelService.getModel();
    const features = learningModelService.extractFeaturesFromLog(log);

    const weights = model.weights || {};
    const rawScore = Object.entries(features).reduce((total, [feature, value]) => {
      return total + Number(value || 0) * Number(weights[feature] || 0);
    }, Number(model.bias || 0));

    const probability = 1 / (1 + Math.exp(-rawScore));

    return res.json({
      logId: log._id,
      attackType: log.attackType,
      features,
      rawScore,
      probability,
      threshold: model.threshold,
      isSuspicious: probability >= Number(model.threshold || 0.7)
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/train-model', async (req, res) => {
  try {
    const result = await learningModelService.trainModel();

    if (!result.success) {
      return res.status(400).json(result);
    }

    return res.json(result);
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/feedback', async (req, res) => {
  try {
    const {
      logId,
      feedback,
      reason,
      notes
    } = req.body;

    if (!logId || !['false_positive', 'confirmed_attack'].includes(feedback)) {
      return res.status(400).json({
        error: 'logId and valid feedback are required.'
      });
    }

    const log = await AttackLog.findById(logId);

    if (!log) {
      return res.status(404).json({
        error: 'Attack log not found.'
      });
    }

    log.feedback = feedback;
    log.feedbackReason = redactSensitiveText(String(reason || '').trim()).slice(0, 2000);
    log.feedbackAt = new Date().toISOString();

    if (notes !== undefined) {
      log.notes = redactSensitiveText(String(notes || '').trim()).slice(0, 2000);
    }

    if (feedback === 'false_positive' && log.signature) {
      const signature = await AttackSignature.findOne({ hash: log.signature });

      if (signature) {
        signature.autoBlock = false;
        signature.notes = `${signature.notes || ''}\nMarked related log as false positive on ${new Date().toISOString()}`.trim();
        await signature.save();
      }
    }

    if (feedback === 'confirmed_attack' && log.signature) {
      const signature = await AttackSignature.findOne({ hash: log.signature });

      if (signature) {
        signature.autoBlock = ['high', 'critical'].includes(signature.severity) || signature.autoBlock;
        await signature.save();
      }
    }

    await log.save();

    return res.json({
      message: 'Feedback recorded successfully.',
      log: publicLog(log)
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/block-ip', async (req, res) => {
  try {
    const {
      ip,
      reason
    } = req.body;

    if (!ip) {
      return res.status(400).json({
        error: 'IP address is required.'
      });
    }

    const blocked = await blockIP(ip, reason || 'Manual block');

    return res.json({
      message: 'IP blocked successfully.',
      blocked
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/unblock-ip', async (req, res) => {
  try {
    const {
      ip
    } = req.body;

    if (!ip) {
      return res.status(400).json({
        error: 'IP address is required.'
      });
    }

    const unblocked = await unblockIP(ip);

    return res.json({
      message: 'IP unblocked successfully.',
      unblocked
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/whitelist', async (req, res) => {
  try {
    const {
      ip,
      reason
    } = req.body;

    if (!ip) {
      return res.status(400).json({
        error: 'IP address is required.'
      });
    }

    const whitelisted = await whitelistIP(ip, reason || 'Trusted IP');

    return res.json({
      message: 'IP whitelisted successfully.',
      whitelisted
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/unwhitelist', async (req, res) => {
  try {
    const {
      ip
    } = req.body;

    if (!ip) {
      return res.status(400).json({
        error: 'IP address is required.'
      });
    }

    const result = await unwhitelistIP(ip);

    return res.json({
      message: 'IP removed from whitelist.',
      result
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/send-alert', async (req, res) => {
  try {
    const {
      ip,
      endpoint,
      message,
      severity
    } = req.body;

    if (!ip || !message) {
      return res.status(400).json({
        error: 'IP and message are required.'
      });
    }

    const alert = await sendAlert({
      type: 'Manual Alert',
      ip,
      endpoint: endpoint || 'N/A',
      message,
      severity: severity || 'medium'
    });

    return res.json({
      message: 'Alert created.',
      alert
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/reset-data', async (req, res) => {
  try {
    if (process.env.ALLOW_RESET_DATA !== 'true') {
      return res.status(403).json({
        error: 'Data reset is disabled. Set ALLOW_RESET_DATA=true to enable it.'
      });
    }

    const snapshot = resetData();
    await loadBlockedIPs();

    return res.json({
      message: 'SecureWatch test data reset successfully.',
      metadata: snapshot.metadata,
      counts: {
        attackLogs: snapshot.attackLogs.length,
        blockedIPs: snapshot.blockedIPs.length,
        whitelistedIPs: snapshot.whitelistedIPs.length,
        attackSignatures: snapshot.attackSignatures.length,
        alerts: snapshot.alerts.length,
        learningModels: snapshot.learningModels.length
      }
    });
  } catch (error) {
    return sendError(res, error);
  }
});

router.get('/export/json', async (req, res) => {
  try {
    const snapshot = getDataSnapshot();

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="securewatch-export.json"');

    return res.send(JSON.stringify(snapshot, null, 2));
  } catch (error) {
    return sendError(res, error);
  }
});

router.get('/export/csv', async (req, res) => {
  try {
    const query = buildLogQuery(req.query);

    const allMatchingLogs = await AttackLog.find(query)
      .sort({ timestamp: -1 });

    const logs = filterLogsPostQuery(allMatchingLogs, req.query);

    const headers = [
      'timestamp',
      'requestId',
      'ip',
      'attackType',
      'endpoint',
      'method',
      'severity',
      'score',
      'blocked',
      'actionTaken',
      'effectiveAction',
      'detectionSources',
      'matchedRules',
      'mlProbability',
      'feedback',
      'userAgent',
      'recommendation'
    ];

    const rows = logs.map(log => {
      return [
        log.timestamp,
        log.requestId,
        log.ip,
        log.attackType,
        log.endpoint,
        log.method,
        log.severity,
        log.score,
        log.blocked,
        log.actionTaken,
        getEffectiveAction(log),
        (log.detectionSources || []).join('|'),
        (log.matchedRules || []).map(rule => rule.id).join('|'),
        log.mlProbability,
        log.feedback || '',
        log.userAgent,
        log.recommendation || ''
      ].map(escapeCsv).join(',');
    });

    const csv = [
      headers.join(','),
      ...rows
    ].join('\n');

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="securewatch-logs.csv"');

    return res.send(csv);
  } catch (error) {
    return sendError(res, error);
  }
});

router.post('/save', async (req, res) => {
  try {
    save(true);

    return res.json({
      message: 'Data saved successfully.',
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    return sendError(res, error);
  }
});

module.exports = router;