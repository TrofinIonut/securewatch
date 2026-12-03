'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const fsSync = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { isSessionCurrent, canAccessRealtimeEvents } = require('../backend/security/sessionGuard');
const {
  getInspectionFailureMode,
  getProductionConfigIssues
} = require('../backend/config/securityConfig');
const {
  getRequestLimits,
  getParsedBodySize,
  checkRequestSize,
  MAX_REQUEST_BODY_BYTES,
  MAX_REQUEST_URL_BYTES
} = require('../backend/middleware/requestSizeGuard');
const {
  REDACTED,
  redactSensitiveText,
  redactSensitiveValue,
  redactUrl,
  redactEvidence,
  redactMatchedRules
} = require('../backend/security/redaction');
const {
  normalizeIP,
  getClientIP,
  getSimulatorClientIP
} = require('../backend/middleware/ipBlocker');
const {
  hashPassword,
  verifyPassword,
  validatePassword,
  PASSWORD_HASH_ITERATIONS
} = require('../backend/services/userStore');
const { getRetentionDays } = require('../backend/services/retentionService');
const { getBehaviorLimits } = require('../backend/security/behaviorAnalyzer');
const { getSimulatorLimits, clampIterations, clampDelayMs } = require('../backend/security/simulatorLimits');
const { writeJsonAtomically, writeJsonAtomicallySync } = require('../backend/services/atomicJsonFile');
const { hashApiKey, safeHashEquals } = require('../backend/services/integrationStore');
const { getSafeHttpError, logSafeError } = require('../backend/security/safeError');

const {
  sanitizeAlertData,
  normalizeAlertIp
} = require('../backend/security/alertSanitizer');
const {
  MAX_WORKFLOW_NOTE_LENGTH,
  MAX_WORKFLOW_NOTES,
  sanitizeWorkflowNote,
  sanitizeWorkflowNotes
} = require('../backend/security/workflowNotes');

test('current sessions require an existing active user and matching token version', () => {
  const user = { username: 'analyst', role: 'analyst', isActive: true, tokenVersion: 3 };
  assert.equal(isSessionCurrent({ username: 'analyst', tokenVersion: 3 }, user), true);
  assert.equal(isSessionCurrent({ username: 'analyst', tokenVersion: 2 }, user), false);
  assert.equal(isSessionCurrent({ username: 'analyst', tokenVersion: 3 }, { ...user, isActive: false }), false);
  assert.equal(isSessionCurrent({ username: 'analyst', tokenVersion: 3 }, null), false);
  assert.equal(isSessionCurrent({ username: 'analyst', tokenVersion: 0 }, user), false);
});

test('legacy sessions without a token version remain compatible as version one', () => {
  assert.equal(
    isSessionCurrent({ username: 'legacy-user' }, { username: 'legacy-user', isActive: true }),
    true
  );
  assert.equal(
    isSessionCurrent({ username: 'legacy-user' }, { username: 'legacy-user', tokenVersion: 2 }),
    false
  );
});

test('production inspection always fails closed and rejects an explicit fail-open setting', () => {
  assert.equal(getInspectionFailureMode({ NODE_ENV: 'development' }), 'open');
  assert.equal(getInspectionFailureMode({ NODE_ENV: 'development', SECUREWATCH_INSPECTION_FAILURE_MODE: 'closed' }), 'closed');
  assert.equal(getInspectionFailureMode({ NODE_ENV: 'production' }), 'closed');
  assert.equal(getInspectionFailureMode({ NODE_ENV: 'production', SECUREWATCH_INSPECTION_FAILURE_MODE: 'open' }), 'closed');
  assert.ok(getProductionConfigIssues({
    NODE_ENV: 'production',
    SECUREWATCH_AUTH_SECRET: 's'.repeat(48),
    SECUREWATCH_ADMIN_PASSWORD: 'correct-horse-battery-staple-2026',
    SECUREWATCH_INSPECTION_FAILURE_MODE: 'open'
  }).some(issue => issue.includes('SECUREWATCH_INSPECTION_FAILURE_MODE=open')));
});

test('request-size limits use bounded defaults and accept valid overrides', () => {
  assert.deepEqual(getRequestLimits({}), {
    maxBodyBytes: 64 * 1024,
    maxUrlBytes: 8 * 1024
  });
  assert.deepEqual(getRequestLimits({
    SECUREWATCH_MAX_REQUEST_BODY_BYTES: '4096',
    SECUREWATCH_MAX_REQUEST_URL_BYTES: '2048'
  }), {
    maxBodyBytes: 4096,
    maxUrlBytes: 2048
  });
  assert.equal(getRequestLimits({ SECUREWATCH_MAX_REQUEST_BODY_BYTES: '0' }).maxBodyBytes, 64 * 1024);
  assert.equal(getRequestLimits({ SECUREWATCH_MAX_REQUEST_BODY_BYTES: String(MAX_REQUEST_BODY_BYTES * 10) }).maxBodyBytes, MAX_REQUEST_BODY_BYTES);
  assert.equal(getRequestLimits({ SECUREWATCH_MAX_REQUEST_URL_BYTES: String(MAX_REQUEST_URL_BYTES * 10) }).maxUrlBytes, MAX_REQUEST_URL_BYTES);
});

test('request-size guard measures parsed JSON objects, strings and buffers', () => {
  assert.equal(getParsedBodySize({ sample: 'hello' }), Buffer.byteLength('{"sample":"hello"}'));
  assert.equal(getParsedBodySize('hello'), 5);
  assert.equal(getParsedBodySize(Buffer.from('hello')), 5);

  const normal = checkRequestSize({
    originalUrl: '/api/test/ping',
    headers: {},
    body: { message: 'hello' }
  });
  assert.equal(normal.allowed, true);

  const oversizedBody = checkRequestSize({
    originalUrl: '/api/test/ping',
    headers: {},
    body: { data: 'x'.repeat(100) }
  }, { SECUREWATCH_MAX_REQUEST_BODY_BYTES: '32' });
  assert.equal(oversizedBody.allowed, false);
  assert.equal(oversizedBody.status, 413);
  assert.equal(oversizedBody.reason, 'body_too_large');

  const oversizedUrl = checkRequestSize({
    originalUrl: `/search?q=${'x'.repeat(100)}`,
    headers: {},
    body: {}
  }, { SECUREWATCH_MAX_REQUEST_URL_BYTES: '32' });
  assert.equal(oversizedUrl.allowed, false);
  assert.equal(oversizedUrl.status, 414);
  assert.equal(oversizedUrl.reason, 'url_too_large');
});

test('safe error logging omits attacker-controlled error messages and stack content', () => {
  const originalError = console.error;
  let captured = '';
  console.error = message => { captured += String(message); };

  try {
    logSafeError('Request processing failed', Object.assign(
      new Error('password=super-secret bearer eyJabc123456789.abcdefghij.klmnopqrst'),
      { code: 'ERR_INVALID_ARG_TYPE' }
    ), 'request-123');
  } finally {
    console.error = originalError;
  }

  assert.match(captured, /error=Error/);
  assert.match(captured, /code=ERR_INVALID_ARG_TYPE/);
  assert.match(captured, /requestId=request-123/);
  assert.equal(captured.includes('super-secret'), false);
  assert.equal(captured.includes('eyJabc123456789'), false);
});

test('HTTP parser errors return safe messages without exposing raw request data', () => {
  const bodyParserError = Object.assign(new Error('Sensitive request body: password=super-secret'), {
    status: 413,
    type: 'entity.too.large',
    body: 'password=super-secret'
  });
  const result = getSafeHttpError(bodyParserError);
  assert.deepEqual(result, {
    status: 413,
    error: 'Invalid request',
    message: 'The request body exceeds the allowed size.'
  });
  assert.equal(JSON.stringify(result).includes('super-secret'), false);
  assert.equal(getSafeHttpError(new Error('database connection includes credentials')).status, 500);
});

test('nested JSON credentials and bearer/JWT values are redacted before storage', () => {
  const secretObject = {
    username: 'analyst',
    password: 'plaintext-password',
    nested: {
      apiKey: 'integration-secret',
      refreshToken: 'refresh-secret',
      safeValue: 'visible'
    }
  };

  const redacted = redactSensitiveValue(secretObject);
  assert.equal(redacted.password, REDACTED);
  assert.equal(redacted.nested.apiKey, REDACTED);
  assert.equal(redacted.nested.refreshToken, REDACTED);
  assert.equal(redacted.nested.safeValue, 'visible');

  const text = redactSensitiveText('password=plaintext Authorization: Bearer abcdef.ghijkl.mnopqr');
  assert.ok(!text.includes('plaintext'));
  assert.ok(!text.includes('abcdef.ghijkl.mnopqr'));
  assert.ok(text.includes(REDACTED));
});

test('URL query parameters with credentials are redacted while ordinary parameters remain', () => {
  const url = redactUrl('/login?password=plaintext&access_token=secret-token&page=2');
  assert.ok(!url.includes('plaintext'));
  assert.ok(!url.includes('secret-token'));
  assert.ok(url.includes('page=2'));
});

test('evidence and matched-rule views redact values associated with secret fields', () => {
  const evidence = redactEvidence([{
    location: 'body.password',
    value: 'plaintext-password',
    matchedPreview: 'plaintext-password',
    normalizedVariant: 'plaintext-password'
  }]);
  assert.equal(evidence[0].value, REDACTED);
  assert.equal(evidence[0].matchedPreview, REDACTED);
  assert.equal(evidence[0].normalizedVariant, REDACTED);

  const rules = redactMatchedRules([{
    id: 'TEST-001',
    matchedLocations: ['body.apiKey'],
    matchedVariants: ['secret'],
    matchedPreviews: ['secret']
  }]);
  assert.deepEqual(rules[0].matchedVariants, [REDACTED]);
  assert.deepEqual(rules[0].matchedPreviews, [REDACTED]);
  assert.ok(!JSON.stringify(rules).includes('secret'));
});

test('IP resolution trusts Express req.ip, not a caller-supplied forwarding header', () => {
  assert.equal(normalizeIP('::ffff:192.0.2.10'), '192.0.2.10');
  assert.equal(normalizeIP('not-an-ip'), 'unknown');
  assert.equal(getClientIP({
    ip: '198.51.100.20',
    headers: { 'x-forwarded-for': '203.0.113.99' },
    socket: { remoteAddress: '198.51.100.20' }
  }), '198.51.100.20');
  assert.equal(getClientIP({
    headers: { 'x-forwarded-for': '203.0.113.99' },
    socket: { remoteAddress: '::ffff:192.0.2.5' }
  }), '192.0.2.5');
});

test('simulated client IPs are honored only on development test endpoints and only from reserved ranges', () => {
  const previousEnvironment = process.env.NODE_ENV;
  process.env.NODE_ENV = 'development';

  const simulatedRequest = {
    path: '/api/test/sql',
    ip: '127.0.0.1',
    headers: {
      'x-securewatch-simulation': 'run-123',
      'x-securewatch-simulated-ip': '192.0.2.42',
      'x-forwarded-for': '203.0.113.99'
    },
    get(name) { return this.headers[name.toLowerCase()] || ''; }
  };

  try {
    assert.equal(getSimulatorClientIP(simulatedRequest), '192.0.2.42');
    assert.equal(getClientIP(simulatedRequest), '192.0.2.42');
    assert.equal(getSimulatorClientIP({ ...simulatedRequest, path: '/api/auth/login' }), null);
    assert.equal(getSimulatorClientIP({
      ...simulatedRequest,
      headers: { ...simulatedRequest.headers, 'x-securewatch-simulated-ip': '8.8.8.8' }
    }), null);

    process.env.NODE_ENV = 'production';
    assert.equal(getSimulatorClientIP(simulatedRequest), null);
    assert.equal(getClientIP(simulatedRequest), '127.0.0.1');
  } finally {
    if (previousEnvironment === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = previousEnvironment;
    }
  }
});

test('new passwords use the stronger hash format and legacy PBKDF2 hashes remain verifiable', () => {
  const password = 'SecureTestPassword2026!';
  validatePassword(password);

  const record = hashPassword(password);
  assert.equal(record.iterations, PASSWORD_HASH_ITERATIONS);
  assert.equal(record.algorithm, 'pbkdf2-sha512');
  assert.equal(verifyPassword(password, {
    passwordHash: record.hash,
    passwordSalt: record.salt,
    passwordHashIterations: record.iterations
  }), true);
  assert.equal(verifyPassword('wrong-password', {
    passwordHash: record.hash,
    passwordSalt: record.salt,
    passwordHashIterations: record.iterations
  }), false);

  const oldSalt = crypto.randomBytes(16).toString('hex');
  const oldHash = crypto.pbkdf2Sync(password, oldSalt, 100000, 64, 'sha512').toString('hex');
  assert.equal(verifyPassword(password, {
    passwordHash: oldHash,
    passwordSalt: oldSalt,
    passwordHashIterations: 100000
  }), true);

  assert.throws(() => validatePassword('short'), /at least 12 characters/);
  assert.throws(() => validatePassword('é'.repeat(513)), /1024 UTF-8 bytes/);
});

test('retention days are clamped to a safe one-to-365-day range', () => {
  assert.equal(getRetentionDays({ retentionDays: 30 }), 30);
  assert.equal(getRetentionDays({ retentionDays: 0 }), 1);
  assert.equal(getRetentionDays({ retentionDays: 1000 }), 365);
  assert.equal(getRetentionDays({ retentionDays: 'invalid' }), 30);
});


test('analyst workflow notes are redacted and bounded before persistence or display', () => {
  const note = sanitizeWorkflowNote({
    id: 'note-1',
    text: 'Investigated incident; password=do-not-store-this Bearer abcdefghijklmnop.qrstuvwxyz012345.abcdefghij012345',
    createdAt: '2026-12-02T00:00:00.000Z',
    createdBy: 'analyst'
  });

  assert.ok(!note.text.includes('do-not-store-this'));
  assert.ok(!note.text.includes('abcdefghijklmnop'));
  assert.ok(note.text.includes(REDACTED));
  assert.equal(note.createdBy, 'analyst');
  assert.equal(sanitizeWorkflowNote({ text: 'x'.repeat(MAX_WORKFLOW_NOTE_LENGTH + 100) }).text.length, MAX_WORKFLOW_NOTE_LENGTH);

  const notes = sanitizeWorkflowNotes(Array.from({ length: MAX_WORKFLOW_NOTES + 50 }, (_, index) => ({
    id: `note-${index}`,
    text: `Note ${index}`
  })));
  assert.equal(notes.length, MAX_WORKFLOW_NOTES);
});


test('behavior-analysis state and tracked input sizes have strict memory bounds', () => {
  const limits = getBehaviorLimits();
  assert.ok(limits.maxTrackedClients <= 3000);
  assert.ok(limits.maxPathsPerClient <= 50);
  assert.ok(limits.pathDiversityThreshold <= 40);
  assert.ok(limits.maxPathsPerClient > limits.pathDiversityThreshold);
  assert.ok(limits.maxTrackedPathLength <= 256);
  assert.ok(limits.maxInputLength >= 512 && limits.maxInputLength <= 50000);
  assert.ok(limits.velocityWindowMs >= 5000 && limits.velocityWindowMs <= 60 * 60 * 1000);
});


test('simulator limits prevent unbounded timeouts, workloads and delays', () => {
  assert.deepEqual(getSimulatorLimits({}), {
    timeoutMs: 5000,
    maxIterations: 50,
    maxDelayMs: 1000
  });
  assert.equal(getSimulatorLimits({ SIMULATOR_TIMEOUT_MS: '999999999' }).timeoutMs, 30000);
  assert.equal(getSimulatorLimits({ SIMULATOR_MAX_ITERATIONS: '999999999' }).maxIterations, 100);
  assert.equal(clampIterations('999999999', 100), 100);
  assert.equal(clampDelayMs('999999999', 1000), 1000);
  assert.equal(clampDelayMs('-5', 1000), 0);
});

test('only active analyst and administrator sessions may subscribe to realtime incident feeds', () => {
  assert.equal(canAccessRealtimeEvents({ username: 'admin', role: 'admin' }), true);
  assert.equal(canAccessRealtimeEvents({ username: 'analyst', role: 'analyst' }), true);
  assert.equal(canAccessRealtimeEvents({ username: 'viewer', role: 'viewer' }), false);
  assert.equal(canAccessRealtimeEvents(null), false);
});


test('JSON stores use complete atomic replacements and owner-only POSIX file permissions', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'securewatch-atomic-test-'));
  const file = path.join(directory, 'store.json');

  try {
    await writeJsonAtomically(file, { version: 1, items: ['before'] });
    await writeJsonAtomically(file, { version: 2, items: ['after', 'complete'] });

    const parsed = JSON.parse(await fs.readFile(file, 'utf8'));
    assert.deepEqual(parsed, { version: 2, items: ['after', 'complete'] });

    if (process.platform !== 'win32') {
      const metadata = await fs.stat(file);
      assert.equal(metadata.mode & 0o777, 0o600);
    }

    const remaining = await fs.readdir(directory);
    assert.deepEqual(remaining, ['store.json']);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});


test('synchronous sensitive stores use unique atomic writes and owner-only permissions', () => {
  const directory = fsSync.mkdtempSync(path.join(os.tmpdir(), 'securewatch-sync-store-'));
  const target = path.join(directory, 'users.json');

  try {
    writeJsonAtomicallySync(target, { users: [{ username: 'admin' }] });
    writeJsonAtomicallySync(target, { users: [{ username: 'analyst' }] });

    assert.deepEqual(JSON.parse(fsSync.readFileSync(target, 'utf8')), {
      users: [{ username: 'analyst' }]
    });
    assert.deepEqual(fsSync.readdirSync(directory), ['users.json']);

    if (process.platform !== 'win32') {
      assert.equal(fsSync.statSync(target).mode & 0o777, 0o600);
    }
  } finally {
    fsSync.rmSync(directory, { recursive: true, force: true });
  }
});

test('integration API-key hashes are compared safely and malformed digests fail closed', () => {
  const key = 'sw_live_' + 'a'.repeat(64);
  const matchingHash = hashApiKey(key);
  const differentHash = hashApiKey('sw_live_' + 'b'.repeat(64));

  assert.equal(safeHashEquals(matchingHash, matchingHash), true);
  assert.equal(safeHashEquals(matchingHash, differentHash), false);
  assert.equal(safeHashEquals('not-a-digest', matchingHash), false);
  assert.equal(safeHashEquals(matchingHash, 'short'), false);
});


test('manual alert data is bounded, normalized and redacted before storage or email', () => {
  const safe = sanitizeAlertData({
    type: 'Manual\nAlert',
    ip: '::ffff:192.0.2.44',
    endpoint: '/inspect?api_key=secret-value',
    message: 'User supplied password=private-value\nPlease review',
    severity: 'unexpected'
  });

  assert.equal(safe.type, 'Manual Alert');
  assert.equal(safe.ip, '192.0.2.44');
  assert.equal(safe.severity, 'medium');
  assert.ok(!safe.endpoint.includes('secret-value'));
  assert.ok(!safe.message.includes('private-value'));
  assert.ok(safe.message.includes('[REDACTED]'));
  assert.equal(normalizeAlertIp('not-an-ip'), 'unknown');
  assert.ok(sanitizeAlertData({ message: 'x'.repeat(5000) }).message.length <= 2000);
});
