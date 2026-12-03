const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { writeJsonAtomically } = require('./atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const INTEGRATIONS_FILE = path.join(__dirname, '..', 'securewatch-integrations.json');

const VALID_MODES = ['monitor', 'blocking'];
const VALID_ENVIRONMENTS = ['development', 'staging', 'production'];

let cachedStore = null;

function nowIso() {
  return new Date().toISOString();
}

function createEmptyStore() {
  return {
    version: 1,
    integrations: {},
    updatedAt: nowIso()
  };
}

function safeReadJson(raw) {
  try {
    return JSON.parse(raw);
  } catch (error) {
    return createEmptyStore();
  }
}

function generateId() {
  return crypto.randomBytes(10).toString('hex');
}

function generateApiKey() {
  return `sw_live_${crypto.randomBytes(32).toString('hex')}`;
}

function hashApiKey(apiKey) {
  return crypto
    .createHash('sha256')
    .update(String(apiKey || ''))
    .digest('hex');
}

function safeHashEquals(storedHash, candidateHash) {
  const stored = String(storedHash || '');
  const candidate = String(candidateHash || '');

  if (!/^[a-f0-9]{64}$/i.test(stored) || !/^[a-f0-9]{64}$/i.test(candidate)) {
    return false;
  }

  return crypto.timingSafeEqual(
    Buffer.from(stored, 'hex'),
    Buffer.from(candidate, 'hex')
  );
}

function getKeyPrefix(apiKey) {
  const value = String(apiKey || '');

  if (value.length <= 16) {
    return value;
  }

  return `${value.slice(0, 12)}...${value.slice(-4)}`;
}

function normalizeMode(mode) {
  const value = String(mode || 'monitor').toLowerCase();

  if (VALID_MODES.includes(value)) {
    return value;
  }

  return 'monitor';
}

function normalizeEnvironment(environment) {
  const value = String(environment || 'development').toLowerCase();

  if (VALID_ENVIRONMENTS.includes(value)) {
    return value;
  }

  return 'development';
}

function publicIntegration(integration) {
  if (!integration) {
    return null;
  }

  return {
    id: integration.id,
    name: integration.name,
    description: integration.description || '',
    targetBaseUrl: integration.targetBaseUrl || '',
    environment: integration.environment,
    mode: integration.mode,
    isActive: Boolean(integration.isActive),
    apiKeyPrefix: integration.apiKeyPrefix || '',
    createdAt: integration.createdAt || null,
    updatedAt: integration.updatedAt || null,
    createdBy: integration.createdBy || null,
    updatedBy: integration.updatedBy || null,
    lastSeenAt: integration.lastSeenAt || null,
    lastDecision: integration.lastDecision || null,
    totalRequests: Number(integration.totalRequests || 0),
    blockedRequests: Number(integration.blockedRequests || 0),
    alertedRequests: Number(integration.alertedRequests || 0)
  };
}

async function saveStore(store) {
  const nextStore = {
    ...store,
    updatedAt: nowIso()
  };

  await writeJsonAtomically(INTEGRATIONS_FILE, nextStore);

  cachedStore = nextStore;

  return cachedStore;
}

async function loadStore() {
  if (cachedStore) {
    return cachedStore;
  }

  try {
    if (!fs.existsSync(INTEGRATIONS_FILE)) {
      cachedStore = await saveStore(createEmptyStore());
      return cachedStore;
    }

    const raw = await fs.promises.readFile(INTEGRATIONS_FILE, 'utf8');
    const parsed = safeReadJson(raw);

    cachedStore = {
      ...createEmptyStore(),
      ...parsed,
      integrations: parsed.integrations && typeof parsed.integrations === 'object'
        ? parsed.integrations
        : {}
    };

    return cachedStore;
  } catch (error) {
    logSafeError('Failed to load integration store', error);
    cachedStore = await saveStore(createEmptyStore());
    return cachedStore;
  }
}

async function listIntegrations() {
  const store = await loadStore();

  return Object.values(store.integrations || {})
    .map(publicIntegration)
    .sort((a, b) => String(a.name).localeCompare(String(b.name)));
}

async function getIntegration(id) {
  const store = await loadStore();
  return store.integrations[String(id || '')] || null;
}

async function getPublicIntegration(id) {
  const integration = await getIntegration(id);
  return publicIntegration(integration);
}

async function createIntegration(input = {}, actor = null) {
  const store = await loadStore();

  const name = String(input.name || '').trim();

  if (!name) {
    throw new Error('Integration name is required.');
  }

  const apiKey = generateApiKey();
  const id = generateId();
  const createdAt = nowIso();

  const integration = {
    id,
    name,
    description: String(input.description || '').trim(),
    targetBaseUrl: String(input.targetBaseUrl || '').trim(),
    environment: normalizeEnvironment(input.environment),
    mode: normalizeMode(input.mode),
    isActive: input.isActive === undefined ? true : Boolean(input.isActive),
    apiKeyHash: hashApiKey(apiKey),
    apiKeyPrefix: getKeyPrefix(apiKey),
    createdAt,
    updatedAt: createdAt,
    createdBy: actor?.username || actor?.name || 'system',
    updatedBy: actor?.username || actor?.name || 'system',
    lastSeenAt: null,
    lastDecision: null,
    totalRequests: 0,
    blockedRequests: 0,
    alertedRequests: 0
  };

  store.integrations[id] = integration;

  await saveStore(store);

  return {
    integration: publicIntegration(integration),
    apiKey
  };
}

async function updateIntegration(id, patch = {}, actor = null) {
  const store = await loadStore();
  const existing = store.integrations[String(id || '')];

  if (!existing) {
    throw new Error('Integration not found.');
  }

  const nextIntegration = {
    ...existing,
    name: patch.name !== undefined
      ? String(patch.name || existing.name).trim()
      : existing.name,
    description: patch.description !== undefined
      ? String(patch.description || '').trim()
      : existing.description,
    targetBaseUrl: patch.targetBaseUrl !== undefined
      ? String(patch.targetBaseUrl || '').trim()
      : existing.targetBaseUrl,
    environment: patch.environment !== undefined
      ? normalizeEnvironment(patch.environment)
      : existing.environment,
    mode: patch.mode !== undefined
      ? normalizeMode(patch.mode)
      : existing.mode,
    isActive: patch.isActive !== undefined
      ? Boolean(patch.isActive)
      : existing.isActive,
    updatedAt: nowIso(),
    updatedBy: actor?.username || actor?.name || 'system'
  };

  store.integrations[nextIntegration.id] = nextIntegration;

  await saveStore(store);

  return publicIntegration(nextIntegration);
}

async function setIntegrationActive(id, isActive, actor = null) {
  return updateIntegration(id, { isActive }, actor);
}

async function regenerateApiKey(id, actor = null) {
  const store = await loadStore();
  const existing = store.integrations[String(id || '')];

  if (!existing) {
    throw new Error('Integration not found.');
  }

  const apiKey = generateApiKey();

  const nextIntegration = {
    ...existing,
    apiKeyHash: hashApiKey(apiKey),
    apiKeyPrefix: getKeyPrefix(apiKey),
    updatedAt: nowIso(),
    updatedBy: actor?.username || actor?.name || 'system'
  };

  store.integrations[nextIntegration.id] = nextIntegration;

  await saveStore(store);

  return {
    integration: publicIntegration(nextIntegration),
    apiKey
  };
}

async function deleteIntegration(id) {
  const store = await loadStore();
  const integration = store.integrations[String(id || '')];

  if (!integration) {
    throw new Error('Integration not found.');
  }

  delete store.integrations[String(id)];

  await saveStore(store);

  return publicIntegration(integration);
}

async function validateApiKey(apiKey) {
  const store = await loadStore();
  const hash = hashApiKey(apiKey);

  let integration = null;
  for (const candidate of Object.values(store.integrations || {})) {
    if (safeHashEquals(candidate.apiKeyHash, hash)) {
      integration = candidate;
    }
  }

  if (!integration) {
    return {
      ok: false,
      reason: 'invalid_api_key',
      integration: null
    };
  }

  if (!integration.isActive) {
    return {
      ok: false,
      reason: 'integration_disabled',
      integration: publicIntegration(integration)
    };
  }

  return {
    ok: true,
    reason: 'valid',
    integration
  };
}

async function recordIntegrationDecision(id, decision = {}) {
  const store = await loadStore();
  const existing = store.integrations[String(id || '')];

  if (!existing) {
    return null;
  }

  const shouldBlock =
    decision.shouldBlockRequest ||
    decision.shouldBlockIP ||
    decision.action === 'block_request' ||
    decision.action === 'block_ip';

  const shouldAlert =
    decision.shouldAlert ||
    decision.action === 'alert' ||
    shouldBlock;

  const nextIntegration = {
    ...existing,
    totalRequests: Number(existing.totalRequests || 0) + 1,
    blockedRequests: Number(existing.blockedRequests || 0) + (shouldBlock ? 1 : 0),
    alertedRequests: Number(existing.alertedRequests || 0) + (shouldAlert ? 1 : 0),
    lastSeenAt: nowIso(),
    lastDecision: {
      action: decision.action || 'allow',
      score: Number(decision.score || decision.riskScore || 0),
      severity: decision.severity || null,
      timestamp: nowIso()
    },
    updatedAt: nowIso()
  };

  store.integrations[nextIntegration.id] = nextIntegration;

  await saveStore(store);

  return publicIntegration(nextIntegration);
}

module.exports = {
  VALID_MODES,
  hashApiKey,
  safeHashEquals,
  VALID_ENVIRONMENTS,
  listIntegrations,
  getIntegration,
  getPublicIntegration,
  createIntegration,
  updateIntegration,
  setIntegrationActive,
  regenerateApiKey,
  deleteIntegration,
  validateApiKey,
  recordIntegrationDecision
};