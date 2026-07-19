const DEFAULT_POLICY = {
  protectionMode: 'balanced',
  autoBlockEnabled: true,
  blockRequestScore: 75,
  blockIpScore: 90,
  blockIpAfterAttacks: 3,
  alertThreshold: 'high',
  logSafeRequests: false
};

const SEVERITY_LEVELS = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

const ALERT_SCORE_BY_THRESHOLD = {
  low: 35,
  medium: 50,
  high: 70,
  critical: 85
};

const ML_ONLY_THRESHOLD = 0.95;

function normalizePolicy(policy = {}) {
  return {
    ...DEFAULT_POLICY,
    ...policy,
    protectionMode: String(policy.protectionMode || DEFAULT_POLICY.protectionMode).toLowerCase(),
    alertThreshold: String(policy.alertThreshold || DEFAULT_POLICY.alertThreshold).toLowerCase(),
    autoBlockEnabled: policy.autoBlockEnabled !== false,
    blockRequestScore: Number(policy.blockRequestScore || DEFAULT_POLICY.blockRequestScore),
    blockIpScore: Number(policy.blockIpScore || DEFAULT_POLICY.blockIpScore),
    blockIpAfterAttacks: Number(policy.blockIpAfterAttacks || DEFAULT_POLICY.blockIpAfterAttacks),
    logSafeRequests: Boolean(policy.logSafeRequests)
  };
}

function getModeAdjustment(policy) {
  if (policy.protectionMode === 'strict') {
    return {
      scoreModifier: -10,
      alertModifier: -10,
      forceAlert: true,
      blockEnabled: true
    };
  }

  if (policy.protectionMode === 'passive' || policy.protectionMode === 'monitor') {
    return {
      scoreModifier: 0,
      alertModifier: 0,
      forceAlert: true,
      blockEnabled: false
    };
  }

  return {
    scoreModifier: 0,
    alertModifier: 0,
    forceAlert: false,
    blockEnabled: true
  };
}

function clampScore(value) {
  const numberValue = Number(value || 0);

  if (Number.isNaN(numberValue)) {
    return 0;
  }

  return Math.max(0, Math.min(numberValue, 100));
}

function normalizeProbability(value) {
  const numberValue = Number(value || 0);

  if (Number.isNaN(numberValue)) {
    return 0;
  }

  if (numberValue > 1) {
    return Math.max(0, Math.min(numberValue / 100, 1));
  }

  return Math.max(0, Math.min(numberValue, 1));
}

function getSeverityLevel(severity) {
  return SEVERITY_LEVELS[String(severity || '').toLowerCase()] || 0;
}

function hasAttackType(items, attackType) {
  return items.some(item => item.attackType === attackType);
}

function hasSeverityAtLeast(items, severity) {
  const requiredLevel = getSeverityLevel(severity);

  return items.some(item => getSeverityLevel(item.severity) >= requiredLevel);
}

function getAlertScoreThreshold(policy, modeAdjustment) {
  const base = ALERT_SCORE_BY_THRESHOLD[policy.alertThreshold] || ALERT_SCORE_BY_THRESHOLD.high;
  return clampScore(base + modeAdjustment.alertModifier);
}

function getRequestBlockThreshold(policy, modeAdjustment) {
  return clampScore(policy.blockRequestScore + modeAdjustment.scoreModifier);
}

function getIpBlockThreshold(policy, modeAdjustment) {
  return clampScore(policy.blockIpScore + modeAdjustment.scoreModifier);
}

function isMlOnlyFinding(finding) {
  return String(finding?.attackType || '') === 'ML Suspicious Request';
}

function getMeaningfulFindings(ruleMatches, behaviorFindings) {
  return [
    ...ruleMatches,
    ...behaviorFindings.filter(finding => !isMlOnlyFinding(finding))
  ];
}

function buildDecision({
  action,
  shouldLog,
  shouldAlert,
  shouldBlockRequest,
  shouldBlockIP,
  reason,
  policy,
  policyDetails = {}
}) {
  return {
    action,
    shouldLog,
    shouldAlert,
    shouldBlockRequest,
    shouldBlockIP,
    reason,
    policyMode: policy.protectionMode,
    policyDetails
  };
}

function decideResponse({
  ip,
  isWhitelisted,
  ruleMatches = [],
  behaviorFindings = [],
  detectionSummary = {},
  risk = {},
  existingSignature = null,
  securityPolicy = {},
  sourceRecentAttackCount = 0
}) {
  const policy = normalizePolicy(securityPolicy);
  const modeAdjustment = getModeAdjustment(policy);

  const riskScore = clampScore(risk.score);
  const mlProbability = normalizeProbability(risk.mlProbability);

  const requestBlockThreshold = getRequestBlockThreshold(policy, modeAdjustment);
  const ipBlockThreshold = getIpBlockThreshold(policy, modeAdjustment);
  const alertScoreThreshold = getAlertScoreThreshold(policy, modeAdjustment);

  const meaningfulFindings = getMeaningfulFindings(ruleMatches, behaviorFindings);

  const criticalRule = hasSeverityAtLeast(ruleMatches, 'critical');
  const highRule = hasSeverityAtLeast(ruleMatches, 'high');

  const honeypot = hasAttackType(behaviorFindings, 'Honeypot Access');
  const bruteForce = hasAttackType(behaviorFindings, 'Brute Force');
  const endpointScanning = hasAttackType(behaviorFindings, 'Endpoint Scanning');

  const autoBlockSignature = Boolean(existingSignature?.autoBlock);
  const repeatedSource = Number(sourceRecentAttackCount || 0) + 1 >= policy.blockIpAfterAttacks;

  const hasRuleOrBehaviorSignal = meaningfulFindings.length > 0;

  const hasVeryHighMlSignal =
    !hasRuleOrBehaviorSignal &&
    !autoBlockSignature &&
    mlProbability >= ML_ONLY_THRESHOLD &&
    riskScore >= alertScoreThreshold;

  const hasSuspicion =
    hasRuleOrBehaviorSignal ||
    autoBlockSignature ||
    hasVeryHighMlSignal;

  const shouldAlert =
    hasSuspicion &&
    (
      riskScore >= alertScoreThreshold ||
      highRule ||
      criticalRule ||
      honeypot ||
      modeAdjustment.forceAlert
    );

  if (!hasSuspicion) {
    return buildDecision({
      action: policy.logSafeRequests ? 'log_safe' : 'allow',
      shouldLog: policy.logSafeRequests,
      shouldAlert: false,
      shouldBlockRequest: false,
      shouldBlockIP: false,
      reason: policy.logSafeRequests
        ? 'No suspicious activity detected; safe request logging is enabled by policy.'
        : 'No suspicious activity detected.',
      policy,
      policyDetails: {
        logSafeRequests: policy.logSafeRequests,
        riskScore,
        mlProbability,
        mlOnlyThreshold: ML_ONLY_THRESHOLD
      }
    });
  }

  if (isWhitelisted) {
    return buildDecision({
      action: shouldAlert ? 'alert' : 'log_only',
      shouldLog: true,
      shouldAlert,
      shouldBlockRequest: false,
      shouldBlockIP: false,
      reason: `IP ${ip} is whitelisted; blocking disabled for trusted source.`,
      policy,
      policyDetails: {
        whitelisted: true,
        riskScore,
        alertScoreThreshold,
        mlProbability
      }
    });
  }

  const blockingAllowed = policy.autoBlockEnabled && modeAdjustment.blockEnabled;

  if (!blockingAllowed) {
    return buildDecision({
      action: shouldAlert ? 'alert' : 'log_only',
      shouldLog: true,
      shouldAlert,
      shouldBlockRequest: false,
      shouldBlockIP: false,
      reason: policy.protectionMode === 'passive' || policy.protectionMode === 'monitor'
        ? 'Suspicious request detected, but passive mode disables automatic blocking.'
        : 'Suspicious request detected, but automatic blocking is disabled by policy.',
      policy,
      policyDetails: {
        autoBlockEnabled: policy.autoBlockEnabled,
        protectionMode: policy.protectionMode,
        riskScore,
        alertScoreThreshold,
        mlProbability
      }
    });
  }

  const shouldBlockByCriticalSignal =
    criticalRule ||
    honeypot ||
    autoBlockSignature ||
    riskScore >= ipBlockThreshold;

  if (shouldBlockByCriticalSignal) {
    return buildDecision({
      action: 'block_ip',
      shouldLog: true,
      shouldAlert: true,
      shouldBlockRequest: true,
      shouldBlockIP: true,
      reason: 'Critical request risk detected; request and source IP will be blocked according to policy.',
      policy,
      policyDetails: {
        riskScore,
        ipBlockThreshold,
        autoBlockSignature,
        criticalRule,
        honeypot,
        sourceRecentAttackCount,
        mlProbability
      }
    });
  }

  const shouldBlockRequest =
    highRule ||
    bruteForce ||
    endpointScanning ||
    riskScore >= requestBlockThreshold;

  if (shouldBlockRequest) {
    const shouldBlockIP =
      riskScore >= ipBlockThreshold ||
      bruteForce ||
      endpointScanning ||
      repeatedSource;

    return buildDecision({
      action: shouldBlockIP ? 'block_ip' : 'block_request',
      shouldLog: true,
      shouldAlert: true,
      shouldBlockRequest: true,
      shouldBlockIP,
      reason: shouldBlockIP
        ? 'High-risk request detected; request and source IP will be blocked according to policy.'
        : 'High-risk request detected; request will be blocked according to policy.',
      policy,
      policyDetails: {
        riskScore,
        requestBlockThreshold,
        ipBlockThreshold,
        blockIpAfterAttacks: policy.blockIpAfterAttacks,
        sourceRecentAttackCount,
        repeatedSource,
        bruteForce,
        endpointScanning,
        mlProbability
      }
    });
  }

  if (shouldAlert) {
    return buildDecision({
      action: 'alert',
      shouldLog: true,
      shouldAlert: true,
      shouldBlockRequest: false,
      shouldBlockIP: false,
      reason: 'Suspicious request detected; request will be logged and alerted according to policy.',
      policy,
      policyDetails: {
        riskScore,
        alertScoreThreshold,
        mlProbability
      }
    });
  }

  return buildDecision({
    action: 'log_only',
    shouldLog: true,
    shouldAlert: false,
    shouldBlockRequest: false,
    shouldBlockIP: false,
    reason: 'Low-risk suspicious request detected; request will be logged for audit.',
    policy,
    policyDetails: {
      riskScore,
      alertScoreThreshold,
      mlProbability
    }
  });
}

module.exports = {
  decideResponse
};