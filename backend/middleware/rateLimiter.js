const rateLimit = require('express-rate-limit');

const AttackLog = require('../models/AttackLog');
const { sendAlert } = require('./alertService');
const { isWhitelisted, getClientIP } = require('./ipBlocker');
const { getPolicySync } = require('../services/securityPolicyStore');
const { redactUrl, redactSensitiveText, redactSensitiveValue } = require('../security/redaction');
const { logSafeError } = require('../security/safeError');

function boundedInteger(value, fallback, min, max) {
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? Math.min(Math.max(parsed, min), max) : fallback;
}

const GLOBAL_WINDOW_MS = boundedInteger(process.env.RATE_LIMIT_WINDOW_MS, 15 * 60 * 1000, 30 * 1000, 24 * 60 * 60 * 1000);
const GLOBAL_MAX_REQUESTS = boundedInteger(process.env.RATE_LIMIT_MAX, 100, 1, 10000);

const STRICT_WINDOW_MS = boundedInteger(process.env.STRICT_RATE_LIMIT_WINDOW_MS, 5 * 60 * 1000, 60 * 1000, 60 * 60 * 1000);
const STRICT_MAX_REQUESTS = boundedInteger(process.env.STRICT_RATE_LIMIT_MAX, 10, 1, 100);

function getActivePolicy() {
  try {
    return getPolicySync() || {};
  } catch (error) {
    return {};
  }
}

function isRateLimitEnabled() {
  const policy = getActivePolicy();

  return policy.rateLimitEnabled !== false;
}

function shouldSkipRateLimit(req) {
  const ip = getClientIP(req);
  req.clientIp = ip;

  if (!isRateLimitEnabled()) {
    return true;
  }

  return isWhitelisted(ip);
}

function getSafeHeaders(req) {
  return {
    'user-agent': redactSensitiveText(req.get('user-agent') || ''),
    'content-type': req.get('content-type') || '',
    origin: req.get('origin') || '',
    referer: redactUrl(req.get('referer') || req.get('referrer') || '')
  };
}

function toPublicAttackLog(attackLog) {
  return {
    _id: attackLog._id,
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
    blocked: attackLog.blocked,
    actionTaken: attackLog.actionTaken,
    timestamp: attackLog.timestamp
  };
}

async function logRateLimitAbuse(req, severity) {
  const ip = getClientIP(req);
  const score = severity === 'high' ? 75 : 55;
  const policy = getActivePolicy();

  const attackLog = new AttackLog({
    requestId: req.id || '',
    ip,
    attackType: 'Rate Limit Abuse',
    endpoint: req.path,
    method: req.method,
    userAgent: redactSensitiveText(req.get('user-agent') || 'Unknown'),
    payload: {
      url: redactUrl(req.originalUrl),
      headers: getSafeHeaders(req),
      reason: 'Too many requests in a configured time window',
      policy: {
        rateLimitEnabled: policy.rateLimitEnabled !== false,
        protectionMode: policy.protectionMode || 'balanced'
      }
    },
    severity,
    score,
    blocked: true,
    actionTaken: 'rate_limited',
    detectionSources: ['rate_limiter'],
    attackTypes: ['Rate Limit Abuse'],
    categories: ['Abuse'],
    evidence: [
      {
        source: 'rate_limiter',
        attackType: 'Rate Limit Abuse',
        severity,
        description: 'The source exceeded the configured request rate limit.',
        location: req.path,
        value: `${req.method} ${redactUrl(req.originalUrl)}`
      }
    ],
    riskReasons: [
      `Rate limit exceeded for ${req.method} ${req.path}`,
      `Policy rateLimitEnabled=${policy.rateLimitEnabled !== false}`
    ],
    recommendation: 'Review the source IP activity. Keep the block if the traffic is abusive.',
    timestamp: new Date().toISOString()
  });

  await attackLog.save();

  const alert = await sendAlert({
    type: 'Rate Limit Abuse',
    ip,
    endpoint: req.path,
    message: `Rate limit exceeded on ${req.method} ${req.path}`,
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

  console.log(`Rate limit exceeded from ${ip} on ${req.method} ${req.path}`);

  return attackLog;
}

async function rateLimitHandler(req, res, severity) {
  try {
    await logRateLimitAbuse(req, severity);
  } catch (error) {
    logSafeError('Error logging rate limit abuse', error, req.id);
  }

  res.setHeader('X-SecureWatch-Detected', 'true');

  return res.status(429).json({
    error: 'Too Many Requests',
    message: severity === 'high'
      ? 'Too many requests to this sensitive endpoint.'
      : 'You have exceeded the request limit. Please try again later.',
    requestId: req.id || null
  });
}

const limiter = rateLimit({
  windowMs: GLOBAL_WINDOW_MS,
  max: GLOBAL_MAX_REQUESTS,
  standardHeaders: true,
  legacyHeaders: false,
  skip: shouldSkipRateLimit,
  validate: {
    trustProxy: false
  },
  handler: async (req, res) => {
    return rateLimitHandler(req, res, 'medium');
  }
});

const strictLimiter = rateLimit({
  windowMs: STRICT_WINDOW_MS,
  max: STRICT_MAX_REQUESTS,
  standardHeaders: true,
  legacyHeaders: false,
  skip: shouldSkipRateLimit,
  validate: {
    trustProxy: false
  },
  handler: async (req, res) => {
    return rateLimitHandler(req, res, 'high');
  }
});

module.exports = limiter;
module.exports.strictLimiter = strictLimiter;