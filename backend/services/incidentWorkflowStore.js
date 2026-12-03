const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { sanitizeWorkflowNotes } = require('../security/workflowNotes');
const { writeJsonAtomically } = require('./atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const WORKFLOW_FILE = path.join(__dirname, '..', 'incident-workflow.json');

const VALID_STATUSES = [
  'open',
  'investigating',
  'resolved',
  'false_positive',
  'ignored'
];

let cachedStore = null;

function createEmptyStore() {
  return {
    version: 1,
    incidents: {},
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

  if (VALID_STATUSES.includes(normalized)) {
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

function defaultWorkflow(incidentId) {
  const now = new Date().toISOString();

  return {
    incidentId,
    status: 'open',
    analystNotes: [],
    feedbackLabel: null,
    assignedTo: null,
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
      incidents: parsed.incidents && typeof parsed.incidents === 'object'
        ? parsed.incidents
        : {}
    };

    return cachedStore;
  } catch (error) {
    logSafeError('Failed to load incident workflow store', error);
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

async function getWorkflow(incidentId) {
  const store = await loadStore();
  const id = String(incidentId || '').trim();

  if (!id) {
    return null;
  }

  const workflow = store.incidents[id] || defaultWorkflow(id);
  return { ...workflow, analystNotes: sanitizeWorkflowNotes(workflow.analystNotes) };
}

async function getWorkflows(incidentIds = []) {
  const store = await loadStore();
  const result = {};

  incidentIds
    .map(id => String(id || '').trim())
    .filter(Boolean)
    .forEach(id => {
      const workflow = store.incidents[id] || defaultWorkflow(id);
      result[id] = { ...workflow, analystNotes: sanitizeWorkflowNotes(workflow.analystNotes) };
    });

  return result;
}

async function updateWorkflow(incidentId, patch = {}, user = null) {
  const store = await loadStore();
  const id = String(incidentId || '').trim();

  if (!id) {
    throw new Error('Incident id is required.');
  }

  const existing = store.incidents[id] || defaultWorkflow(id);
  const now = new Date().toISOString();

  const nextWorkflow = {
    ...existing,
    ...patch,
    incidentId: id,
    status: normalizeStatus(patch.status || existing.status),
    analystNotes: sanitizeWorkflowNotes(
      Array.isArray(patch.analystNotes) ? patch.analystNotes : existing.analystNotes || []
    ),
    updatedAt: now,
    updatedBy: getActor(user)
  };

  store.incidents[id] = nextWorkflow;

  await saveStore(store);

  return nextWorkflow;
}

async function setWorkflowStatus(incidentId, status, note = '', user = null) {
  const current = await getWorkflow(incidentId);

  if (!current) {
    throw new Error('Incident id is required.');
  }

  const notes = Array.isArray(current.analystNotes)
    ? [...current.analystNotes]
    : [];

  const cleanNote = String(note || '').trim();

  if (cleanNote) {
    notes.unshift(createNote(cleanNote, user));
  }

  let feedbackLabel = current.feedbackLabel || null;

  if (status === 'false_positive') {
    feedbackLabel = 'false_positive';
  }

  if (status === 'resolved') {
    feedbackLabel = feedbackLabel || 'confirmed_attack';
  }

  return updateWorkflow(
    incidentId,
    {
      status,
      analystNotes: notes,
      feedbackLabel
    },
    user
  );
}

async function addWorkflowNote(incidentId, note, user = null) {
  const current = await getWorkflow(incidentId);

  if (!current) {
    throw new Error('Incident id is required.');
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
    incidentId,
    {
      analystNotes: notes
    },
    user
  );
}

async function getWorkflowStats() {
  const store = await loadStore();
  const workflows = Object.values(store.incidents || {});

  const stats = {
    totalTracked: workflows.length,
    open: 0,
    investigating: 0,
    resolved: 0,
    false_positive: 0,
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
  VALID_STATUSES,
  getWorkflow,
  getWorkflows,
  updateWorkflow,
  setWorkflowStatus,
  addWorkflowNote,
  getWorkflowStats
};