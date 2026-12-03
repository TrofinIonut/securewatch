'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { parseTrustProxySetting, isValidTrustProxySetting } = require('../backend/security/proxyTrust');

const {
  DEVELOPMENT_AUTH_SECRET,
  getAuthSecret,
  getProductionConfigIssues,
  isPlaceholderSecret,
  isWeakOrPlaceholderAdminPassword,
  shouldEnableTestRoutes,
  validateProductionConfig
} = require('../backend/config/securityConfig');

const validProductionEnv = {
  NODE_ENV: 'production',
  SECUREWATCH_AUTH_SECRET: '9f7d4a2c6e8b1d3f5a7c0e2b4d6f8a1c9e3b5d7f0a2c4e6b8d1f3a5c7e9b0d2f',
  SECUREWATCH_ADMIN_PASSWORD: 'correct-horse-battery-staple-2026'
};

test('development retains the documented local-only authentication fallback', () => {
  assert.equal(getAuthSecret({ NODE_ENV: 'development' }), DEVELOPMENT_AUTH_SECRET);
});

test('production accepts a configured non-placeholder authentication secret', () => {
  assert.equal(
    getAuthSecret({ NODE_ENV: 'production', SECUREWATCH_AUTH_SECRET: '9f7d4a2c6e8b1d3f5a7c0e2b4d6f8a1c9e3b5d7f0a2c4e6b8d1f3a5c7e9b0d2f' }),
    '9f7d4a2c6e8b1d3f5a7c0e2b4d6f8a1c9e3b5d7f0a2c4e6b8d1f3a5c7e9b0d2f'
  );
});

test('production refuses a missing or placeholder authentication secret', () => {
  assert.throws(
    () => getAuthSecret({ NODE_ENV: 'production' }),
    /SECUREWATCH_AUTH_SECRET must be configured/
  );
  assert.throws(
    () => getAuthSecret({
      NODE_ENV: 'production',
      SECUREWATCH_AUTH_SECRET: 'ChangeThisToALongRandomSecretBeforeProduction123456'
    }),
    /SECUREWATCH_AUTH_SECRET must be configured/
  );
});

test('placeholder and short authentication secrets are identified', () => {
  assert.equal(isPlaceholderSecret('short-secret'), true);
  assert.equal(isPlaceholderSecret('ChangeThisToALongRandomSecretBeforeProduction123456'), true);
  assert.equal(isPlaceholderSecret('s'.repeat(48)), true);
  assert.equal(isPlaceholderSecret('9f7d4a2c6e8b1d3f5a7c0e2b4d6f8a1c9e3b5d7f0a2c4e6b8d1f3a5c7e9b0d2f'), false);
});

test('default and placeholder administrator passwords are rejected for production', () => {
  assert.equal(isWeakOrPlaceholderAdminPassword(undefined), true);
  assert.equal(isWeakOrPlaceholderAdminPassword('admin123'), true);
  assert.equal(isWeakOrPlaceholderAdminPassword('ChangeThisPasswordBeforeProduction'), true);
  assert.equal(isWeakOrPlaceholderAdminPassword('correct-horse-battery-staple-2026'), false);
});

test('production configuration identifies all high-risk settings', () => {
  const issues = getProductionConfigIssues({
    ...validProductionEnv,
    SECUREWATCH_ADMIN_PASSWORD: 'admin123',
    ALLOW_RESET_DATA: 'true',
    CSRF_ENFORCEMENT_DISABLED: 'true'
  });

  assert.equal(issues.length, 3);
  assert.match(issues[0], /SECUREWATCH_ADMIN_PASSWORD/);
  assert.match(issues[1], /ALLOW_RESET_DATA/);
  assert.match(issues[2], /CSRF_ENFORCEMENT_DISABLED/);
});

test('production startup validation fails closed when security settings are unsafe', () => {
  assert.throws(
    () => validateProductionConfig({ NODE_ENV: 'production' }),
    /Production security configuration is invalid/
  );

  assert.deepEqual(validateProductionConfig(validProductionEnv), []);
});

test('production startup validation refuses fail-open inspection mode', () => {
  assert.throws(
    () => validateProductionConfig({ ...validProductionEnv, SECUREWATCH_INSPECTION_FAILURE_MODE: 'open' }),
    /SECUREWATCH_INSPECTION_FAILURE_MODE=open is not permitted/
  );
});

test('production startup validation refuses reset and disabled-CSRF flags', () => {
  assert.throws(
    () => validateProductionConfig({ ...validProductionEnv, ALLOW_RESET_DATA: 'true' }),
    /ALLOW_RESET_DATA=true is not permitted/
  );

  assert.throws(
    () => validateProductionConfig({ ...validProductionEnv, CSRF_ENFORCEMENT_DISABLED: 'true' }),
    /CSRF_ENFORCEMENT_DISABLED=true is not permitted/
  );
});

test('test-only endpoints are enabled in development and disabled in production', () => {
  assert.equal(shouldEnableTestRoutes({ NODE_ENV: 'development' }), true);
  assert.equal(shouldEnableTestRoutes({}), true);
  assert.equal(shouldEnableTestRoutes({ NODE_ENV: 'production' }), false);
});


test('trusted proxy settings are restricted to explicit, bounded hop counts', () => {
  assert.equal(parseTrustProxySetting(undefined), false);
  assert.equal(parseTrustProxySetting('false'), false);
  assert.equal(parseTrustProxySetting('true'), 1);
  assert.equal(parseTrustProxySetting('2'), 2);
  assert.equal(parseTrustProxySetting('0'), false);
  assert.equal(parseTrustProxySetting('-1'), false);
  assert.equal(parseTrustProxySetting('11'), false);
  assert.equal(parseTrustProxySetting('Infinity'), false);
  assert.equal(parseTrustProxySetting('1.5'), false);
  assert.equal(isValidTrustProxySetting('10'), true);
  assert.equal(isValidTrustProxySetting('11'), false);
  assert.equal(isValidTrustProxySetting('all'), false);
});

test('production rejects invalid proxy trust and non-origin frontend URLs', () => {
  assert.ok(getProductionConfigIssues({
    ...validProductionEnv,
    TRUST_PROXY: '-1'
  }).some(issue => issue.includes('TRUST_PROXY')));

  assert.ok(getProductionConfigIssues({
    ...validProductionEnv,
    FRONTEND_ORIGIN_PRODUCTION: 'https://example.com/dashboard'
  }).some(issue => issue.includes('FRONTEND_ORIGIN')));

  assert.ok(getProductionConfigIssues({
    ...validProductionEnv,
    FRONTEND_ORIGIN_PRODUCTION: 'https://user:pass@example.com'
  }).some(issue => issue.includes('FRONTEND_ORIGIN')));
});
