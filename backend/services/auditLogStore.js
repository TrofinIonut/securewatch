const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { redactSensitiveText, redactSensitiveValue } = require('../security/redaction');
const { writeJsonAtomically } = require('./atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const AUDIT_FILE = path.join(__dirname, '..', 'audit-log.json');
const configuredMaxEvents = Number(process.env.SECUREWATCH_AUDIT_MAX_EVENTS || 1500);
const MAX_AUDIT_EVENTS = Number.isSafeInteger(configuredMaxEvents) && configuredMaxEvents > 0
  ? Math.min(configuredMaxEvents, 100000)
  : 1500;

let cachedStore = null;

function createEmptyStore() {
  return {
    version: 1,
    events: [],
    updatedAt: new Date().toISOString()
  };
}

function safeReadJson(raw) {
  try {
    return JSON.parse(raw);
  } catch (error) {
    return createEmptyStore();
  }
}

function getActorFromRequest(req) {
  if (req?.user?.username) {
    return req.user.username;
  }

  if (req?.user?.name) {
    return req.user.name;
  }

  return 'anonymous';
}

function getIpFromRequest(req) {
  // req.ip already applies Express's configured trusted-proxy policy. Never
  // trust X-Forwarded-For directly because clients can supply that header.
  return req?.ip || req?.socket?.remoteAddress || 'unknown';
}

function normalizeSeverity(value) {
  const severity = String(value || 'info').toLowerCase();

  if (['info', 'success', 'warning', 'critical'].includes(severity)) {
    return severity;
  }

  return 'info';
}

async function loadStore() {
  if (cachedStore) {
    return cachedStore;
  }

  try {
    if (!fs.existsSync(AUDIT_FILE)) {
      cachedStore = createEmptyStore();
      return cachedStore;
    }

    const raw = await fs.promises.readFile(AUDIT_FILE, 'utf8');
    const parsed = safeReadJson(raw);

    cachedStore = {
      ...createEmptyStore(),
      ...parsed,
      events: Array.isArray(parsed.events) ? parsed.events : []
    };

    return cachedStore;
  } catch (error) {
    logSafeError('Failed to load audit log store', error);
    cachedStore = createEmptyStore();
    return cachedStore;
  }
}

async function saveStore(store) {
  const nextStore = {
    ...store,
    events: Array.isArray(store.events)
      ? store.events.slice(0, MAX_AUDIT_EVENTS)
      : [],
    updatedAt: new Date().toISOString()
  };

  await writeJsonAtomically(AUDIT_FILE, nextStore);

  cachedStore = nextStore;

  return cachedStore;
}

async function addAuditEvent(event = {}, req = null) {
  try {
    const store = await loadStore();

    const nextEvent = {
      id: crypto.randomBytes(10).toString('hex'),
      timestamp: new Date().toISOString(),
      actor: redactSensitiveText(event.actor || getActorFromRequest(req)),
      action: redactSensitiveText(event.action || 'unknown.action'),
      type: event.type || 'system',
      severity: normalizeSeverity(event.severity),
      entityType: event.entityType || null,
      entityId: event.entityId === undefined ? null : redactSensitiveValue(event.entityId),
      message: redactSensitiveText(event.message || 'Audit event recorded.'),
      metadata: redactSensitiveValue(event.metadata || {}),
      requestId: req?.id || null,
      ip: event.ip || getIpFromRequest(req),
      userAgent: redactSensitiveText(req?.headers?.['user-agent'] || '') || null
    };

    store.events.unshift(nextEvent);

    await saveStore(store);

    return nextEvent;
  } catch (error) {
    logSafeError('Failed to record audit event', error);
    return null;
  }
}

async function listAuditEvents(options = {}) {
  const store = await loadStore();

  const limit = Math.min(Math.max(Number(options.limit || 200), 1), 1000);
  const offset = Math.max(Number(options.offset || 0), 0);

  const search = String(options.search || '').trim().toLowerCase();
  const type = String(options.type || 'all').toLowerCase();
  const severity = String(options.severity || 'all').toLowerCase();
  const actor = String(options.actor || '').trim().toLowerCase();

  let events = [...store.events];

  if (type !== 'all') {
    events = events.filter(event => String(event.type || '').toLowerCase() === type);
  }

  if (severity !== 'all') {
    events = events.filter(event => String(event.severity || '').toLowerCase() === severity);
  }

  if (actor) {
    events = events.filter(event => String(event.actor || '').toLowerCase().includes(actor));
  }

  if (search) {
    events = events.filter(event => {
      const haystack = JSON.stringify(event).toLowerCase();
      return haystack.includes(search);
    });
  }

  const total = events.length;
  const paged = events.slice(offset, offset + limit);

  return {
    events: paged.map(event => redactSensitiveValue(event)),
    total,
    limit,
    offset,
    hasMore: offset + limit < total
  };
}


async function pruneAuditEvents(cutoffIso) {
  const cutoff = new Date(cutoffIso).getTime();
  if (!Number.isFinite(cutoff)) {
    throw new Error('A valid audit retention cutoff is required.');
  }

  const store = await loadStore();
  const before = store.events.length;
  store.events = store.events.filter(event => {
    const timestamp = new Date(event.timestamp || 0).getTime();
    // Preserve malformed timestamps for manual review rather than silently
    // deleting records whose age cannot be established.
    return !Number.isFinite(timestamp) || timestamp >= cutoff;
  });

  const deletedCount = before - store.events.length;
  if (deletedCount > 0) {
    await saveStore(store);
  }

  return deletedCount;
}

async function getAuditStats() {
  const store = await loadStore();

  const stats = {
    total: store.events.length,
    bySeverity: {
      info: 0,
      success: 0,
      warning: 0,
      critical: 0
    },
    byType: {},
    byAction: {},
    recent24h: 0
  };

  const cutoff = Date.now() - 24 * 60 * 60 * 1000;

  store.events.forEach(event => {
    const severity = normalizeSeverity(event.severity);
    const type = event.type || 'system';
    const action = event.action || 'unknown.action';

    stats.bySeverity[severity] += 1;
    stats.byType[type] = (stats.byType[type] || 0) + 1;
    stats.byAction[action] = (stats.byAction[action] || 0) + 1;

    if (new Date(event.timestamp).getTime() >= cutoff) {
      stats.recent24h += 1;
    }
  });

  return stats;
}

module.exports = {
  addAuditEvent,
  listAuditEvents,
  getAuditStats,
  pruneAuditEvents
};