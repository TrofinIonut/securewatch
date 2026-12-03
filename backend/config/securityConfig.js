'use strict';

const DEVELOPMENT_AUTH_SECRET = 'securewatch-development-secret-change-this';
const { isValidTrustProxySetting } = require('../security/proxyTrust');

function normalizeBoolean(value) {
  return String(value || '').trim().toLowerCase() === 'true';
}

function isPlaceholderSecret(value) {
  const secret = String(value || '').trim();
  const normalized = secret.toLowerCase();

  const uniqueCharacterCount = new Set(secret).size;

  return (
    secret.length < 32 ||
    uniqueCharacterCount < 12 ||
    /change[\s_-]*this/.test(normalized) ||
    normalized.includes('placeholder') ||
    /development[\s_-]*secret/.test(normalized)
  );
}

function isWeakOrPlaceholderAdminPassword(value) {
  const password = String(value || '');
  const normalized = password.trim().toLowerCase();

  return (
    password.trim().length < 12 ||
    normalized === 'admin123' ||
    /change[\s_-]*this/.test(normalized) ||
    normalized.includes('placeholder') ||
    normalized.includes('example') ||
    /replace[\s_-]*me/.test(normalized) ||
    /default[\s_-]*password/.test(normalized)
  );
}

/**
 * Returns security issues that must be resolved before running in production.
 * This function is deliberately pure so the production checks can test it
 * without loading the Express application or reading local environment files.
 */
function getInspectionFailureMode(env = process.env) {
  const configured = String(env.SECUREWATCH_INSPECTION_FAILURE_MODE || '').trim().toLowerCase();
  const isProduction = String(env.NODE_ENV || 'development').trim().toLowerCase() === 'production';
  if (isProduction) {
    return 'closed';
  }

  if (configured === 'open' || configured === 'closed') {
    return configured;
  }

  return 'open';
}

function getProductionConfigIssues(env = process.env) {
  const issues = [];

  if (isPlaceholderSecret(env.SECUREWATCH_AUTH_SECRET)) {
    issues.push(
      'SECUREWATCH_AUTH_SECRET must be configured with a non-placeholder value of at least 32 characters.'
    );
  }

  if (isWeakOrPlaceholderAdminPassword(env.SECUREWATCH_ADMIN_PASSWORD)) {
    issues.push(
      'SECUREWATCH_ADMIN_PASSWORD must be at least 12 characters and must not be a default or placeholder value.'
    );
  }

  if (normalizeBoolean(env.ALLOW_RESET_DATA)) {
    issues.push(
      'ALLOW_RESET_DATA=true is not permitted in production because it enables runtime data resets.'
    );
  }

  if (normalizeBoolean(env.CSRF_ENFORCEMENT_DISABLED)) {
    issues.push(
      'CSRF_ENFORCEMENT_DISABLED=true is not permitted in production.'
    );
  }

  if (!isValidTrustProxySetting(env.TRUST_PROXY)) {
    issues.push('TRUST_PROXY must be false, true (one proxy hop), or an integer from 0 to 10.');
  }

  const configuredOrigin = env.FRONTEND_ORIGIN_PRODUCTION || env.FRONTEND_ORIGIN;
  if (configuredOrigin) {
    try {
      const originUrl = new URL(String(configuredOrigin));
      if (
        !['http:', 'https:'].includes(originUrl.protocol) ||
        originUrl.username ||
        originUrl.password ||
        originUrl.pathname !== '/' ||
        originUrl.search ||
        originUrl.hash
      ) {
        issues.push('FRONTEND_ORIGIN_PRODUCTION or FRONTEND_ORIGIN must be an HTTP(S) origin without a path, query, fragment, or embedded credentials.');
      }
    } catch (error) {
      issues.push('FRONTEND_ORIGIN_PRODUCTION or FRONTEND_ORIGIN must be a valid absolute HTTP(S) origin.');
    }
  }

  const failureMode = String(env.SECUREWATCH_INSPECTION_FAILURE_MODE || '').trim().toLowerCase();
  if (failureMode && !['open', 'closed'].includes(failureMode)) {
    issues.push('SECUREWATCH_INSPECTION_FAILURE_MODE must be either open or closed.');
  }
  if (String(env.NODE_ENV || '').trim().toLowerCase() === 'production' && failureMode === 'open') {
    issues.push('SECUREWATCH_INSPECTION_FAILURE_MODE=open is not permitted in production.');
  }

  return issues;
}

function validateProductionConfig(env = process.env) {
  if (String(env.NODE_ENV || 'development').trim().toLowerCase() !== 'production') {
    return [];
  }

  const issues = getProductionConfigIssues(env);

  if (issues.length > 0) {
    throw new Error(
      `Production security configuration is invalid:\n${issues.map(issue => `- ${issue}`).join('\n')}`
    );
  }

  return [];
}

function getAuthSecret(env = process.env) {
  const configuredSecret = String(env.SECUREWATCH_AUTH_SECRET || '').trim();
  const isProduction = String(env.NODE_ENV || 'development').trim().toLowerCase() === 'production';

  if (isProduction && isPlaceholderSecret(configuredSecret)) {
    throw new Error(
      'SECUREWATCH_AUTH_SECRET must be configured with a non-placeholder value of at least 32 characters before production can start.'
    );
  }

  return configuredSecret || DEVELOPMENT_AUTH_SECRET;
}

function shouldEnableTestRoutes(env = process.env) {
  return String(env.NODE_ENV || 'development').trim().toLowerCase() !== 'production';
}

module.exports = {
  DEVELOPMENT_AUTH_SECRET,
  getAuthSecret,
  getInspectionFailureMode,
  getProductionConfigIssues,
  isPlaceholderSecret,
  isWeakOrPlaceholderAdminPassword,
  shouldEnableTestRoutes,
  validateProductionConfig
};
