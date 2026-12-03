const crypto = require('crypto');

const AttackLog = require('../models/AttackLog');
const AttackSignature = require('../models/AttackSignature');

const { blockIP } = require('../middleware/ipBlocker');
const { sendAlert } = require('../middleware/alertService');

const { preview } = require('./normalizer');
const { flattenEvidence } = require('./ruleEngine');
const { severityRank } = require('./attackRules');
const {
  isSensitiveKey,
  redactSensitiveText,
  redactSensitiveValue,
  redactUrl,
  redactEvidence,
  redactMatchedRules
} = require('./redaction');

function safeArray(value) {
  return Array.isArray(value) ? value : [];
}

function safeText(value, fallback = '') {
  if (value === undefined || value === null) {
    return fallback;
  }

  return String(value);
}

function uniqueValues(values) {
  return Array.from(
    new Set(
      safeArray(values)
        .map(value => safeText(value).trim())
        .filter(Boolean)
    )
  );
}

function getHighestSeverity(values = []) {
  return safeArray(values).reduce((highest, current) => {
    if (!current) {
      return highest;
    }

    const currentRank = severityRank[current] || 0;
    const highestRank = severityRank[highest] || 0;

    return currentRank > highestRank ? current : highest;
  }, 'low');
}

function getConfidenceFromSeverity(severity) {
  if (severity === 'critical') {
    return 0.95;
  }

  if (severity === 'high') {
    return 0.85;
  }

  if (severity === 'medium') {
    return 0.65;
  }

  return 0.45;
}

function getRiskReasons(risk = {}, policy = {}, detectionSummary = {}) {
  const reasons = [
    ...safeArray(risk.reasons),
    ...safeArray(risk.riskReasons)
  ];

  if (risk.baseScore > 0) {
    reasons.push(`Base evidence score: ${risk.baseScore}`);
  }

  if (risk.ruleBonus > 0) {
    reasons.push(`Rule evidence bonus: +${risk.ruleBonus}`);
  }

  if (risk.behaviorBonus > 0) {
    reasons.push(`Behavioral evidence bonus: +${risk.behaviorBonus}`);
  }

  if (risk.signatureBonus > 0) {
    reasons.push(`Known signature bonus: +${risk.signatureBonus}`);
  }

  if (risk.mlBonus > 0) {
    reasons.push(`Learning model bonus: +${risk.mlBonus}`);
  }

  if (detectionSummary.matchedRuleCount > 0) {
    reasons.push(`${detectionSummary.matchedRuleCount} detection rule(s) matched.`);
  }

  if (detectionSummary.behaviorFindingCount > 0) {
    reasons.push(`${detectionSummary.behaviorFindingCount} behavioral finding(s) matched.`);
  }

  if (policy.reason) {
    reasons.push(`Policy decision: ${policy.reason}`);
  }

  return uniqueValues(reasons);
}

function getPrimaryEvidence(evidence = []) {
  return safeArray(evidence)
    .filter(item => item && (item.matchedPreview || item.summary || item.description))
    .slice(0, 5)
    .map(item => ({
      source: item.source,
      ruleId: item.ruleId || item.findingId || '',
      attackType: item.attackType || '',
      severity: item.severity || '',
      location: item.location || '',
      matchedPreview: item.matchedPreview || item.value || '',
      normalizedVariant: item.normalizedVariant || '',
      decodedFrom: item.decodedFrom || null,
      summary: item.summary || item.description || ''
    }));
}

function buildMatchedRuleView(ruleMatches = []) {
  return safeArray(ruleMatches).map(match => {
    const evidence = safeArray(match.evidence);
    const locations = uniqueValues(evidence.map(item => item.location));
    const variants = uniqueValues(evidence.map(item => item.normalizedVariant));
    const previews = uniqueValues(evidence.map(item => item.matchedPreview)).slice(0, 5);

    return {
      id: match.id,
      attackType: match.attackType,
      category: match.category,
      severity: match.severity,
      baseScore: match.baseScore,
      description: match.description,
      evidenceCount: evidence.length,
      matchedLocations: locations,
      matchedVariants: locations.some(isSensitiveKey)
        ? ['[REDACTED]']
        : variants.map(redactSensitiveText),
      matchedPreviews: locations.some(isSensitiveKey)
        ? ['[REDACTED]']
        : previews.map(redactSensitiveText),
      explanation: redactSensitiveValue(match.explanation || {
        ruleId: match.id,
        attackType: match.attackType,
        category: match.category,
        severity: match.severity,
        baseScore: match.baseScore,
        description: match.description,
        evidenceCount: evidence.length,
        matchedLocations: locations,
        matchedVariants: variants,
        summary: `${match.attackType} matched ${evidence.length} evidence item(s).`
      })
    };
  });
}

function buildBehaviorFindingView(behaviorFindings = []) {
  return safeArray(behaviorFindings).map(finding => {
    const evidenceItems = Array.isArray(finding.evidence)
      ? finding.evidence
      : finding.evidence
        ? [finding.evidence]
        : [];

    return {
      id: finding.id,
      attackType: finding.attackType,
      category: finding.category,
      severity: finding.severity,
      score: finding.score,
      description: finding.description,
      evidenceCount: evidenceItems.length,
      evidence: redactEvidence(evidenceItems),
      explanation: `${finding.attackType} was identified by behavioral analysis.`
    };
  });
}

function buildExplanation({
  attackType,
  detectionSummary,
  evidence,
  matchedRules,
  behaviorFindings,
  risk,
  policy,
  mlResult
}) {
  const primaryEvidence = getPrimaryEvidence(evidence);
  const ruleCount = matchedRules.length;
  const behaviorCount = behaviorFindings.length;
  const riskReasons = getRiskReasons(risk, policy, detectionSummary);
  const mlProbability = Number(mlResult?.probability || 0);

  const headline = ruleCount > 0
    ? `${attackType} was detected by ${ruleCount} rule match(es).`
    : behaviorCount > 0
      ? `${attackType} was detected by behavioral analysis.`
      : `${attackType} was detected by risk scoring.`;

  const actionExplanation = policy.shouldBlockIP
    ? 'The request was logged, alerted, blocked, and the source IP was marked for blocking.'
    : policy.shouldBlockRequest
      ? 'The request was logged, alerted, and blocked according to the active policy.'
      : policy.shouldAlert
        ? 'The request was logged and an alert was generated according to the active policy.'
        : 'The request was logged for investigation according to the active policy.';

  return {
    headline,
    detectionSummary: detectionSummary.summary || headline,
    actionExplanation,
    primaryEvidence,
    ruleCount,
    behaviorCount,
    riskScore: Number(risk.score || 0),
    severity: risk.severity || detectionSummary.highestSeverity || 'low',
    mlProbability,
    riskReasons,
    operatorSteps: buildOperatorSteps({
      attackType,
      severity: risk.severity,
      policy,
      ruleCount,
      behaviorCount
    })
  };
}

function buildOperatorSteps({
  attackType,
  severity,
  policy,
  ruleCount,
  behaviorCount
}) {
  const steps = [];

  steps.push('Review the matched evidence and confirm whether the request was expected for this application.');

  if (ruleCount > 0) {
    steps.push('Check the matched rule IDs and the request field where the suspicious value appeared.');
  }

  if (behaviorCount > 0) {
    steps.push('Review behavioral context such as repeated requests, endpoint scanning, honeypot access, or missing headers.');
  }

  if (severity === 'critical' || policy.shouldBlockIP) {
    steps.push('Keep the source IP blocked if the activity is confirmed malicious.');
  } else if (severity === 'high' || policy.shouldBlockRequest) {
    steps.push('Monitor the source IP for repeated attempts and block it if the pattern continues.');
  } else {
    steps.push('Keep the event as log-only unless similar activity repeats.');
  }

  if (attackType === 'Multiple Attack Vectors') {
    steps.push('Check each listed attack type separately because the request matched more than one category.');
  }

  return steps;
}

function getRecommendation(policy = {}, risk = {}, attackType = 'Suspicious Request') {
  if (policy.shouldBlockIP) {
    return `${attackType} reached a critical risk level. Keep the IP block active while reviewing the evidence and affected endpoint.`;
  }

  if (policy.shouldBlockRequest) {
    return `${attackType} reached the request blocking threshold. Review the matched evidence and consider blocking the source IP if attempts repeat.`;
  }

  if (policy.shouldAlert) {
    return `${attackType} was detected and alerted. Review the matched rule, source IP, request location, and risk reasons before taking action.`;
  }

  if (risk.severity === 'medium' || risk.severity === 'high' || risk.severity === 'critical') {
    return `${attackType} was logged with elevated risk. Review the evidence and monitor the source for repeated activity.`;
  }

  return 'Review the event evidence and keep it as log-only unless similar activity repeats.';
}

function buildAttackSignature(req, detectionSummary, artifacts) {
  const method = safeText(req.method || 'GET').toUpperCase();
  const path = safeText(req.path || artifacts.path || '/').toLowerCase();

  const signatureParts = [
    method,
    path,
    safeArray(detectionSummary.attackTypes).sort().join('|'),
    safeArray(detectionSummary.categories).sort().join('|'),
    safeText(detectionSummary.primaryAttackType || ''),
    redactSensitiveText(safeText(artifacts.normalizedPreview || '')).slice(0, 500)
  ];

  return crypto
    .createHash('sha256')
    .update(signatureParts.join('::'))
    .digest('hex');
}

async function getExistingSignature(hash) {
  if (!hash) {
    return null;
  }

  return AttackSignature.findOne({ hash });
}

async function updateSignatureRecord({
  hash,
  attackType,
  severity,
  payloadSummary,
  autoBlockCandidate = false,
  matchedRules = [],
  score = 0
}) {
  if (!hash) {
    return null;
  }

  const existing = await AttackSignature.findOne({ hash });
  const now = new Date().toISOString();
  const matchedRuleIds = uniqueValues(matchedRules.map(rule => rule.id));

  if (!existing) {
    const created = new AttackSignature({
      hash,
      attackType,
      category: '',
      severity,
      count: 1,
      autoBlock: Boolean(autoBlockCandidate),
      firstSeen: now,
      lastSeen: now,
      payloadSummary: preview(redactSensitiveText(payloadSummary || ''), 260),
      matchedRules: matchedRuleIds,
      lastScore: Number(score || 0),
      confidence: getConfidenceFromSeverity(severity),
      tags: uniqueValues([attackType, severity]).map(item => item.toLowerCase().replace(/\s+/g, '-')),
      notes: ''
    });

    await created.save();
    return created;
  }

  existing.attackType = attackType || existing.attackType;
  existing.severity = getHighestSeverity([existing.severity, severity]);
  existing.count = Number(existing.count || 0) + 1;
  existing.lastSeen = now;
  existing.payloadSummary = preview(redactSensitiveText(payloadSummary || existing.payloadSummary || ''), 260);
  existing.matchedRules = uniqueValues([
    ...safeArray(existing.matchedRules),
    ...matchedRuleIds
  ]);
  existing.lastScore = Number(score || existing.lastScore || 0);
  existing.confidence = Math.max(
    Number(existing.confidence || 0),
    getConfidenceFromSeverity(existing.severity)
  );

  if (autoBlockCandidate) {
    existing.autoBlock = true;
  }

  await existing.save();
  return existing;
}

function toPublicAttackLog(attackLog) {
  return {
    _id: attackLog._id,
    requestId: attackLog.requestId,
    ip: attackLog.ip,
    attackType: attackLog.attackType,
    endpoint: attackLog.endpoint,
    method: attackLog.method,
    userAgent: redactSensitiveText(attackLog.userAgent || ''),
    payload: {
      ...redactSensitiveValue(attackLog.payload || {}),
      url: redactUrl(attackLog.payload?.url || '')
    },
    severity: attackLog.severity,
    signature: attackLog.signature,
    score: attackLog.score,
    feedback: attackLog.feedback,
    feedbackReason: redactSensitiveText(attackLog.feedbackReason || ''),
    feedbackAt: attackLog.feedbackAt,
    blocked: attackLog.blocked,
    actionTaken: attackLog.actionTaken,
    detectionSources: attackLog.detectionSources,
    attackTypes: attackLog.attackTypes,
    categories: attackLog.categories,
    matchedRules: redactMatchedRules(attackLog.matchedRules),
    behaviorFindings: redactSensitiveValue(attackLog.behaviorFindings || []),
    evidence: redactEvidence(attackLog.evidence),
    riskReasons: (attackLog.riskReasons || []).map(redactSensitiveText),
    mlProbability: attackLog.mlProbability,
    mlFeatures: attackLog.mlFeatures,
    recommendation: attackLog.recommendation,
    explanation: redactSensitiveValue(attackLog.explanation || {}),
    notes: redactSensitiveText(attackLog.notes || ''),
    timestamp: attackLog.timestamp
  };
}

async function emitAlertIfNeeded({
  req,
  io,
  ip,
  endpoint,
  attackType,
  severity,
  score,
  policy
}) {
  if (!policy.shouldAlert) {
    return null;
  }

  const alertType = policy.shouldBlockIP
    ? 'Auto Block'
    : policy.shouldBlockRequest
      ? 'Blocked Request'
      : 'Security Event';

  const alert = await sendAlert({
    type: alertType,
    ip,
    endpoint,
    message: `${alertType}: ${attackType} detected with risk score ${score}`,
    severity
  });

  if (io && alert) {
    io.emit('new-alert', { alert });
  }

  return alert;
}

async function createIncident({
  req,
  io,
  ip,
  artifacts,
  ruleMatches,
  behaviorFindings,
  detectionSummary,
  risk,
  policy,
  mlResult,
  signatureHash
}) {
  const userAgent = req.get('user-agent') || 'Unknown';
  const evidence = redactEvidence(flattenEvidence(ruleMatches, behaviorFindings));
  const attackType = detectionSummary.primaryAttackType || 'Suspicious Request';

  const matchedRules = redactMatchedRules(buildMatchedRuleView(ruleMatches));
  const behaviorFindingView = buildBehaviorFindingView(behaviorFindings);
  const riskReasons = getRiskReasons(risk, policy, detectionSummary);

  const signatureRecord = await updateSignatureRecord({
    hash: signatureHash,
    attackType,
    severity: risk.severity,
    payloadSummary: artifacts.bodyString || artifacts.queryString || artifacts.url,
    autoBlockCandidate: policy.shouldBlockIP,
    matchedRules,
    score: risk.score
  });

  const explanation = buildExplanation({
    attackType,
    detectionSummary,
    evidence,
    matchedRules,
    behaviorFindings: behaviorFindingView,
    risk,
    policy,
    mlResult
  });

  const attackLog = new AttackLog({
    requestId: req.id || '',
    ip,
    attackType,
    endpoint: req.path,
    method: req.method,
    userAgent: redactSensitiveText(userAgent),
    payload: {
      url: redactUrl(artifacts.url),
      query: redactSensitiveValue(req.query || {}),
      body: redactSensitiveValue(req.body || {}),
      headers: redactSensitiveValue(artifacts.safeHeaders || {}),
      rawPreview: redactSensitiveText(artifacts.rawPreview || ''),
      normalizedPreview: redactSensitiveText(artifacts.normalizedPreview || '')
    },
    severity: risk.severity,
    signature: signatureHash,
    score: risk.score,
    feedback: null,
    feedbackReason: '',
    blocked: policy.shouldBlockRequest || policy.shouldBlockIP,
    actionTaken: policy.action,
    detectionSources: detectionSummary.detectionSources,
    attackTypes: detectionSummary.attackTypes,
    categories: detectionSummary.categories,
    matchedRules,
    behaviorFindings: behaviorFindingView,
    evidence,
    riskReasons: riskReasons.map(redactSensitiveText),
    mlProbability: Number(mlResult?.probability || 0),
    mlFeatures: mlResult?.features || {},
    recommendation: getRecommendation(policy, risk, attackType),
    explanation: redactSensitiveValue(explanation)
  });

  await attackLog.save();

  if (io) {
    io.emit('attack-detected', {
      log: toPublicAttackLog(attackLog)
    });
  }

  await emitAlertIfNeeded({
    req,
    io,
    ip,
    endpoint: req.path,
    attackType,
    severity: risk.severity,
    score: risk.score,
    policy
  });

  let blockedIP = null;

  if (policy.shouldBlockIP) {
    blockedIP = await blockIP(ip, `${attackType} risk score ${risk.score}`);

    if (io && blockedIP) {
      io.emit('ip-blocked', {
        blockedIP
      });
    }
  }

  return {
    attackLog,
    signatureRecord,
    blockedIP
  };
}

module.exports = {
  buildAttackSignature,
  getExistingSignature,
  updateSignatureRecord,
  createIncident,
  toPublicAttackLog
};