const fs = require('fs');
const path = require('path');
const { writeJsonAtomically } = require('./atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const POLICY_FILE = path.join(__dirname, '..', 'security-policy.json');

let cachedPolicy = null;

function defaultPolicy() {
  return {
    version: 1,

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

    retentionDays: 30,

    updatedAt: new Date().toISOString(),
    updatedBy: 'system'
  };
}

function clampNumber(value, min, max, fallback) {
  const numberValue = Number(value);

  if (Number.isNaN(numberValue)) {
    return fallback;
  }

  return Math.min(Math.max(numberValue, min), max);
}

function toBoolean(value, fallback) {
  if (typeof value === 'boolean') {
    return value;
  }

  if (value === 'true') {
    return true;
  }

  if (value === 'false') {
    return false;
  }

  return fallback;
}

function sanitizePolicy(input = {}) {
  const base = defaultPolicy();
  const merged = {
    ...base,
    ...input
  };

  const allowedModes = ['monitor', 'balanced', 'strict'];
  const allowedThresholds = ['low', 'medium', 'high', 'critical'];

  return {
    ...merged,

    protectionMode: allowedModes.includes(merged.protectionMode)
      ? merged.protectionMode
      : base.protectionMode,

    autoBlockEnabled: toBoolean(merged.autoBlockEnabled, base.autoBlockEnabled),
    blockRequestScore: clampNumber(merged.blockRequestScore, 1, 100, base.blockRequestScore),
    blockIpScore: clampNumber(merged.blockIpScore, 1, 100, base.blockIpScore),
    blockIpAfterAttacks: clampNumber(merged.blockIpAfterAttacks, 1, 25, base.blockIpAfterAttacks),

    alertThreshold: allowedThresholds.includes(merged.alertThreshold)
      ? merged.alertThreshold
      : base.alertThreshold,

    rateLimitEnabled: toBoolean(merged.rateLimitEnabled, base.rateLimitEnabled),
    csrfProtectionEnabled: toBoolean(merged.csrfProtectionEnabled, base.csrfProtectionEnabled),
    staticNoiseFilteringEnabled: toBoolean(
      merged.staticNoiseFilteringEnabled,
      base.staticNoiseFilteringEnabled
    ),
    honeypotMonitoringEnabled: toBoolean(
      merged.honeypotMonitoringEnabled,
      base.honeypotMonitoringEnabled
    ),

    learningModelEnabled: toBoolean(merged.learningModelEnabled, base.learningModelEnabled),
    signatureDetectionEnabled: toBoolean(
      merged.signatureDetectionEnabled,
      base.signatureDetectionEnabled
    ),
    behaviorAnalysisEnabled: toBoolean(
      merged.behaviorAnalysisEnabled,
      base.behaviorAnalysisEnabled
    ),

    logSafeRequests: toBoolean(merged.logSafeRequests, base.logSafeRequests),
    notifyOnCritical: toBoolean(merged.notifyOnCritical, base.notifyOnCritical),

    retentionDays: clampNumber(merged.retentionDays, 1, 365, base.retentionDays)
  };
}

function loadPolicySync() {
  if (cachedPolicy) {
    return cachedPolicy;
  }

  try {
    if (!fs.existsSync(POLICY_FILE)) {
      cachedPolicy = defaultPolicy();
      return cachedPolicy;
    }

    const raw = fs.readFileSync(POLICY_FILE, 'utf8');
    cachedPolicy = sanitizePolicy(JSON.parse(raw));
    return cachedPolicy;
  } catch (error) {
    logSafeError('Failed to load security policy. Using defaults', error);
    cachedPolicy = defaultPolicy();
    return cachedPolicy;
  }
}

async function loadPolicy() {
  if (cachedPolicy) {
    return cachedPolicy;
  }

  try {
    const raw = await fs.promises.readFile(POLICY_FILE, 'utf8');
    cachedPolicy = sanitizePolicy(JSON.parse(raw));
    return cachedPolicy;
  } catch (error) {
    cachedPolicy = defaultPolicy();
    return cachedPolicy;
  }
}

async function savePolicy(nextPolicy, user = null) {
  const current = await loadPolicy();

  const sanitized = sanitizePolicy({
    ...current,
    ...nextPolicy,
    updatedAt: new Date().toISOString(),
    updatedBy: user?.username || user?.name || 'system'
  });

  await writeJsonAtomically(POLICY_FILE, sanitized);

  cachedPolicy = sanitized;

  return sanitized;
}

async function resetPolicy(user = null) {
  const reset = {
    ...defaultPolicy(),
    updatedAt: new Date().toISOString(),
    updatedBy: user?.username || user?.name || 'system'
  };

  await writeJsonAtomically(POLICY_FILE, reset);

  cachedPolicy = reset;

  return reset;
}

function getPolicySync() {
  return loadPolicySync();
}

module.exports = {
  defaultPolicy,
  getPolicySync,
  loadPolicy,
  savePolicy,
  resetPolicy
};