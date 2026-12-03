'use strict';

const net = require('net');
const { redactSensitiveText, redactUrl } = require('./redaction');

const VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);

function cleanText(value, maxLength, fallback = '') {
  const normalized = redactSensitiveText(String(value ?? ''))
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  return normalized.slice(0, maxLength) || fallback;
}

function normalizeAlertIp(value) {
  let candidate = String(value || '').trim();
  if (candidate.startsWith('::ffff:')) {
    candidate = candidate.slice(7);
  }
  return net.isIP(candidate) ? candidate.toLowerCase() : 'unknown';
}

function sanitizeAlertData(input = {}) {
  const requestedSeverity = String(input.severity || 'medium').trim().toLowerCase();
  const severity = VALID_SEVERITIES.has(requestedSeverity) ? requestedSeverity : 'medium';

  return {
    type: cleanText(input.type, 120, 'Security Event'),
    ip: normalizeAlertIp(input.ip),
    endpoint: redactUrl(cleanText(input.endpoint, 512)),
    message: cleanText(input.message, 2000, 'Security event detected.'),
    severity
  };
}

module.exports = {
  VALID_SEVERITIES,
  cleanText,
  normalizeAlertIp,
  sanitizeAlertData
};
