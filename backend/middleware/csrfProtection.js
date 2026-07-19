const crypto = require('crypto');

const AttackLog = require('../models/AttackLog');
const { sendAlert } = require('./alertService');
const { getClientIP } = require('./ipBlocker');
const { getPolicySync } = require('../services/securityPolicyStore');

const csrfTokens = new Map();

const CSRF_TOKEN_LIFETIME_MS = Number(
  process.env.CSRF_TOKEN_LIFETIME_MS || 15 * 60 * 1000
);

const PROTECTED_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const ALWAYS_EXEMPT_ROUTES = [
  '/api/auth',
  '/api/policy',
  '/api/users',
  '/api/diagnostics',
  '/api/workflow',
  '/api/alert-workflow',
  '/api/audit',
  '/api/simulator',
  '/api/test',
  '/api/security/csrf-token',
  '/health'
];

function getActivePolicy() {
  try {
    return getPolicySync() || {};
  } catch (error) {
    return {};
  }
}

function cleanupTokens() {
  const now = Date.now();

  for (const [token, data] of csrfTokens.entries()) {
    if (!data || data.expiresAt < now) {
      csrfTokens.delete(token);
    }
  }
}

function getTokenFromRequest(req) {
  return (
    req.get('x-csrf-token') ||
    req.get('x-xsrf-token') ||
    req.body?.csrfToken ||
    req.body?._csrf ||
    ''
  );
}

function isAlwaysExempt(req) {
  return ALWAYS_EXEMPT_ROUTES.some(route => req.path.startsWith(route));
}

function shouldProtectRoute(req) {
  const policy = getActivePolicy();

  if (policy.csrfProtectionEnabled === false) {
    return false;
  }

  if (process.env.CSRF_ENFORCEMENT_DISABLED === 'true') {
    return false;
  }

  if (!PROTECTED_METHODS.has(req.method)) {
    return false;
  }

  if (isAlwaysExempt(req)) {
    return false;
  }

  if (process.env.CSRF_PROTECT_ALL === 'true') {
    return true;
  }

  if (req.path.startsWith('/api/site')) {
    return true;
  }

  if (
    req.path.startsWith('/api/security') &&
    process.env.CSRF_PROTECT_ADMIN === 'true'
  ) {
    return true;
  }

  return false;
}

function createCsrfToken(req) {
  cleanupTokens();

  const token = crypto.randomBytes(32).toString('hex');
  const ip = getClientIP(req);
  const userAgent = req.get('user-agent') || 'Unknown';
  const now = Date.now();

  csrfTokens.set(token, {
    ip,
    userAgent,
    createdAt: now,
    expiresAt: now + CSRF_TOKEN_LIFETIME_MS
  });

  return token;
}

function getFailureSeverity(reason) {
  if (reason === 'context_mismatch') {
    return 'high';
  }

  return 'medium';
}

function getFailureMessage(reason) {
  if (reason === 'missing') {
    return 'CSRF token missing';
  }

  if (reason === 'invalid_or_expired') {
    return 'CSRF token invalid or expired';
  }

  if (reason === 'context_mismatch') {
    return 'CSRF token context mismatch';
  }

  return 'CSRF validation failed';
}

function toPublicAttackLog(attackLog) {
  return {
    _id: attackLog._id,
    ip: attackLog.ip,
    attackType: attackLog.attackType,
    endpoint: attackLog.endpoint,
    method: attackLog.method,
    userAgent: attackLog.userAgent,
    payload: attackLog.payload,
    severity: attackLog.severity,
    signature: attackLog.signature,
    score: attackLog.score,
    blocked: attackLog.blocked,
    actionTaken: attackLog.actionTaken,
    timestamp: attackLog.timestamp
  };
}

async function logCsrfFailure(req, reason) {
  const ip = getClientIP(req);
  const severity = getFailureSeverity(reason);
  const score = severity === 'high' ? 75 : 60;
  const policy = getActivePolicy();

  const attackLog = new AttackLog({
    requestId: req.id || '',
    ip,
    attackType: 'CSRF Attempt',
    endpoint: req.path,
    method: req.method,
    userAgent: req.get('user-agent') || 'Unknown',
    payload: {
      url: req.originalUrl,
      reason,
      headers: {
        'user-agent': req.get('user-agent') || '',
        'content-type': req.get('content-type') || '',
        origin: req.get('origin') || '',
        referer: req.get('referer') || req.get('referrer') || ''
      },
      policy: {
        csrfProtectionEnabled: policy.csrfProtectionEnabled !== false,
        protectionMode: policy.protectionMode || 'balanced'
      }
    },
    severity,
    score,
    blocked: true,
    actionTaken: 'csrf_block',
    detectionSources: ['csrf_protection'],
    attackTypes: ['CSRF Attempt'],
    categories: ['Request Forgery'],
    evidence: [
      {
        source: 'csrf_protection',
        attackType: 'CSRF Attempt',
        severity,
        description: getFailureMessage(reason),
        location: req.path,
        value: reason
      }
    ],
    riskReasons: [
      getFailureMessage(reason),
      `Policy csrfProtectionEnabled=${policy.csrfProtectionEnabled !== false}`
    ],
    recommendation: 'Verify whether the request originated from a legitimate form or client.',
    timestamp: new Date().toISOString()
  });

  await attackLog.save();

  const alert = await sendAlert({
    type: 'CSRF Attempt',
    ip,
    endpoint: req.path,
    message: `${getFailureMessage(reason)} on ${req.method} ${req.path}`,
    severity
  });

  const io = req.app?.locals?.io || null;

  if (io) {
    io.emit('attack-detected', {
      log: toPublicAttackLog(attackLog)
    });

    if (alert) {
      io.emit('new-alert', { alert });
    }
  }

  return attackLog;
}

async function rejectCsrf(req, res, reason) {
  try {
    await logCsrfFailure(req, reason);
  } catch (error) {
    console.error('Error logging CSRF failure:', error.message);
  }

  res.setHeader('X-SecureWatch-Detected', 'true');

  return res.status(403).json({
    error: getFailureMessage(reason),
    message: 'State-changing requests require a valid CSRF token.',
    requestId: req.id || null
  });
}

async function verifyCsrfToken(req, res, next) {
  if (!shouldProtectRoute(req)) {
    return next();
  }

  cleanupTokens();

  const token = getTokenFromRequest(req);

  if (!token) {
    return rejectCsrf(req, res, 'missing');
  }

  const tokenData = csrfTokens.get(token);

  if (!tokenData || tokenData.expiresAt < Date.now()) {
    csrfTokens.delete(token);
    return rejectCsrf(req, res, 'invalid_or_expired');
  }

  const currentIP = getClientIP(req);
  const currentUserAgent = req.get('user-agent') || 'Unknown';

  if (tokenData.ip !== currentIP || tokenData.userAgent !== currentUserAgent) {
    csrfTokens.delete(token);
    return rejectCsrf(req, res, 'context_mismatch');
  }

  if (process.env.CSRF_SINGLE_USE !== 'false') {
    csrfTokens.delete(token);
  }

  return next();
}

module.exports = {
  createCsrfToken,
  verifyCsrfToken
};