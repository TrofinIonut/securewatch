const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { sanitizeWorkflowNotes } = require('../security/workflowNotes');
const { writeJsonAtomically } = require('./atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const WORKFLOW_FILE = path.join(__dirname, '..', 'alert-workflow.json');

const VALID_ALERT_STATUSES = [
  'open',
  'acknowledged',
  'resolved',
  'ignored'
];

let cachedStore = null;

function createEmptyStore() {
  return {
    version: 1,
    alerts: {},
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

function normalizeStatus(status) {
  const normalized = String(status || 'open').toLowerCase();

  if (VALID_ALERT_STATUSES.includes(normalized)) {
    return normalized;
  }

  return 'open';
}

function getActor(user) {
  if (!user) {
    return 'system';
  }

  return user.username || user.name || 'system';
}

function createNote(text, user) {
  return {
    id: crypto.randomBytes(8).toString('hex'),
    text: sanitizeWorkflowNotes([{ text }])[0]?.text || '',
    createdAt: new Date().toISOString(),
    createdBy: getActor(user)
  };
}

function defaultWorkflow(alertId) {
  const now = new Date().toISOString();

  return {
    alertId,
    status: 'open',
    analystNotes: [],
    createdAt: now,
    updatedAt: now,
    updatedBy: 'system'
  };
}

async function loadStore() {
  if (cachedStore) {
    return cachedStore;
  }

  try {
    if (!fs.existsSync(WORKFLOW_FILE)) {
      cachedStore = createEmptyStore();
      return cachedStore;
    }

    const raw = await fs.promises.readFile(WORKFLOW_FILE, 'utf8');
    const parsed = safeReadJson(raw);

    cachedStore = {
      ...createEmptyStore(),
      ...parsed,
      alerts: parsed.alerts && typeof parsed.alerts === 'object'
        ? parsed.alerts
        : {}
    };

    return cachedStore;
  } catch (error) {
    logSafeError('Failed to load alert workflow store', error);
    cachedStore = createEmptyStore();
    return cachedStore;
  }
}

async function saveStore(store) {
  const nextStore = {
    ...store,
    updatedAt: new Date().toISOString()
  };

  await writeJsonAtomically(WORKFLOW_FILE, nextStore);

  cachedStore = nextStore;

  return cachedStore;
}

async function getWorkflow(alertId) {
  const store = await loadStore();
  const id = String(alertId || '').trim();

  if (!id) {
    return null;
  }

  return {
    ...(store.alerts[id] || defaultWorkflow(id)),
    analystNotes: sanitizeWorkflowNotes((store.alerts[id] || defaultWorkflow(id)).analystNotes)
  };
}

async function getWorkflows(alertIds = []) {
  const store = await loadStore();
  const result = {};

  alertIds
    .map(id => String(id || '').trim())
    .filter(Boolean)
    .forEach(id => {
      const workflow = store.alerts[id] || defaultWorkflow(id);
      result[id] = { ...workflow, analystNotes: sanitizeWorkflowNotes(workflow.analystNotes) };
    });

  return result;
}

async function updateWorkflow(alertId, patch = {}, user = null) {
  const store = await loadStore();
  const id = String(alertId || '').trim();

  if (!id) {
    throw new Error('Alert id is required.');
  }

  const existing = store.alerts[id] || defaultWorkflow(id);
  const now = new Date().toISOString();

  const nextWorkflow = {
    ...existing,
    ...patch,
    alertId: id,
    status: normalizeStatus(patch.status || existing.status),
    analystNotes: sanitizeWorkflowNotes(
      Array.isArray(patch.analystNotes) ? patch.analystNotes : existing.analystNotes || []
    ),
    updatedAt: now,
    updatedBy: getActor(user)
  };

  store.alerts[id] = nextWorkflow;

  await saveStore(store);

  return nextWorkflow;
}

async function setWorkflowStatus(alertId, status, note = '', user = null) {
  const current = await getWorkflow(alertId);

  if (!current) {
    throw new Error('Alert id is required.');
  }

  const notes = Array.isArray(current.analystNotes)
    ? [...current.analystNotes]
    : [];

  const cleanNote = String(note || '').trim();

  if (cleanNote) {
    notes.unshift(createNote(cleanNote, user));
  }

  return updateWorkflow(
    alertId,
    {
      status,
      analystNotes: notes
    },
    user
  );
}

async function addWorkflowNote(alertId, note, user = null) {
  const current = await getWorkflow(alertId);

  if (!current) {
    throw new Error('Alert id is required.');
  }

  const cleanNote = String(note || '').trim();

  if (!cleanNote) {
    throw new Error('Note text is required.');
  }

  const notes = Array.isArray(current.analystNotes)
    ? [...current.analystNotes]
    : [];

  notes.unshift(createNote(cleanNote, user));

  return updateWorkflow(
    alertId,
    {
      analystNotes: notes
    },
    user
  );
}

async function getWorkflowStats() {
  const store = await loadStore();
  const workflows = Object.values(store.alerts || {});

  const stats = {
    totalTracked: workflows.length,
    open: 0,
    acknowledged: 0,
    resolved: 0,
    ignored: 0
  };

  workflows.forEach(workflow => {
    const status = normalizeStatus(workflow.status);

    if (stats[status] !== undefined) {
      stats[status] += 1;
    }
  });

  return stats;
}

module.exports = {
  VALID_ALERT_STATUSES,
  getWorkflow,
  getWorkflows,
  updateWorkflow,
  setWorkflowStatus,
  addWorkflowNote,
  getWorkflowStats
};