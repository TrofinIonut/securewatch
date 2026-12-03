const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { writeJsonAtomicallySync } = require('../services/atomicJsonFile');
const { logSafeError } = require('../security/safeError');

const DATA_FILE = path.join(__dirname, '..', 'securewatch-data.json');
const SAVE_INTERVAL_MS = Number(process.env.JSON_STORE_SAVE_INTERVAL_MS || 5000);

const defaultData = {
  attackLogs: [
    {
      _id: 'log-seed-1',
      requestId: 'seed-request-1',
      ip: '185.220.101.7',
      attackType: 'SQL Injection',
      endpoint: '/api/test/sql',
      method: 'GET',
      userAgent: 'sqlmap/1.0',
      payload: {
        url: '/api/test/sql?id=1 OR 1=1',
        query: { id: '1 OR 1=1' },
        body: {},
        headers: { 'user-agent': 'sqlmap/1.0' },
        rawPreview: 'id=1 OR 1=1',
        normalizedPreview: 'id=1 or 1=1'
      },
      severity: 'critical',
      signature: 'seed-sqli-signature',
      score: 92,
      feedback: null,
      feedbackReason: '',
      feedbackAt: null,
      blocked: true,
      actionTaken: 'block_ip',
      detectionSources: ['rule_engine'],
      attackTypes: ['SQL Injection'],
      categories: ['Injection'],
      matchedRules: [
        {
          id: 'SQLI-003',
          attackType: 'SQL Injection',
          category: 'Injection',
          severity: 'critical',
          baseScore: 86,
          description: 'Detects boolean SQL injection conditions.'
        }
      ],
      behaviorFindings: [],
      evidence: [
        {
          source: 'rule_engine',
          ruleId: 'SQLI-003',
          location: 'query.id',
          matchedPreview: 'or 1=1'
        }
      ],
      riskReasons: ['Base detection score 86', '1 matched detection rule(s), +4'],
      mlProbability: 0.84,
      mlFeatures: {},
      recommendation: 'Source IP was blocked. Review the incident evidence and keep the block if the traffic is malicious.',
      timestamp: new Date().toISOString()
    },
    {
      _id: 'log-seed-2',
      requestId: 'seed-request-2',
      ip: '45.77.25.110',
      attackType: 'XSS',
      endpoint: '/api/test/comment',
      method: 'POST',
      userAgent: 'Mozilla/5.0',
      payload: {
        url: '/api/test/comment',
        query: {},
        body: { comment: '<script>alert(1)</script>' },
        headers: { 'user-agent': 'Mozilla/5.0' },
        rawPreview: '<script>alert(1)</script>',
        normalizedPreview: '<script>alert(1)</script>'
      },
      severity: 'high',
      signature: 'seed-xss-signature',
      score: 78,
      feedback: 'false_positive',
      feedbackReason: 'Known test payload',
      feedbackAt: null,
      blocked: true,
      actionTaken: 'block_request',
      detectionSources: ['rule_engine'],
      attackTypes: ['XSS'],
      categories: ['Client-Side Injection'],
      matchedRules: [
        {
          id: 'XSS-001',
          attackType: 'XSS',
          category: 'Client-Side Injection',
          severity: 'high',
          baseScore: 82,
          description: 'Detects script tag injection.'
        }
      ],
      behaviorFindings: [],
      evidence: [
        {
          source: 'rule_engine',
          ruleId: 'XSS-001',
          location: 'body.comment',
          matchedPreview: '<script>alert(1)</script>'
        }
      ],
      riskReasons: ['Base detection score 82', '1 matched detection rule(s), +4'],
      mlProbability: 0.72,
      mlFeatures: {},
      recommendation: 'Request was blocked. Review matched rules and consider blocking the IP if repeated attempts continue.',
      timestamp: new Date(Date.now() - 3600000).toISOString()
    }
  ],
  blockedIPs: [
    {
      _id: 'blocked-seed-1',
      ip: '185.220.101.7',
      reason: 'Repeated SQL Injection attempts',
      isBlocked: true,
      blockCount: 3,
      firstBlockedAt: new Date().toISOString(),
      lastBlockedAt: new Date().toISOString(),
      source: 'automatic',
      lastAttackType: 'SQL Injection',
      severity: 'critical',
      notes: ''
    }
  ],
  whitelistedIPs: [
    {
      _id: 'whitelist-seed-1',
      ip: '127.0.0.1',
      reason: 'Local development access',
      addedAt: new Date().toISOString()
    },
    {
      _id: 'whitelist-seed-2',
      ip: '::1',
      reason: 'IPv6 localhost',
      addedAt: new Date().toISOString()
    }
  ],
  attackSignatures: [
    {
      _id: 'sig-seed-1',
      hash: 'seed-sqli-signature',
      attackType: 'SQL Injection',
      category: 'Injection',
      severity: 'critical',
      count: 3,
      autoBlock: true,
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      payloadSummary: 'id=1 OR 1=1',
      matchedRules: ['SQLI-003'],
      lastScore: 92,
      confidence: 0.9,
      tags: ['seed', 'sql-injection'],
      notes: ''
    }
  ],
  learningModels: [
    {
      _id: 'model-seed-1',
      modelName: 'default',
      weights: {
        hasStaticAttackPattern: 2.1,
        hasSql: 1.8,
        hasXss: 1.5,
        hasPathTraversal: 2.0,
        hasCommandInjection: 2.2,
        hasNoSql: 1.4,
        hasLdap: 1.2,
        hasSsti: 1.8,
        hasXxe: 1.8,
        suspiciousUserAgent: 0.8,
        suspiciousEndpoint: 0.6,
        signatureKnown: 1.2,
        highRequestVelocity: 1.0,
        highPathDiversity: 1.2,
        missingReferer: 0.3,
        missingAcceptLanguage: 0.2,
        honeypotTriggered: 2.4
      },
      bias: 0.5,
      threshold: 0.7,
      trainedAt: new Date().toISOString(),
      stats: {
        labeledLogs: 2,
        positiveLogs: 1,
        negativeLogs: 1,
        lastTrainedAt: new Date().toISOString()
      }
    }
  ],
  alerts: [
    {
      _id: 'alert-seed-1',
      type: 'Security Event',
      ip: '185.220.101.7',
      endpoint: '/api/test/sql',
      message: 'SQL Injection detected from known malicious IP',
      severity: 'critical',
      sent: false,
      deliveryMethod: 'console',
      timestamp: new Date().toISOString()
    }
  ],
  metadata: {
    schemaVersion: 2,
    app: 'SecureWatch',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  }
};

let data = null;
let dirty = false;
let saveTimer = null;

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function generateId() {
  if (crypto.randomUUID) {
    return crypto.randomUUID();
  }

  return crypto.randomBytes(16).toString('hex');
}

function ensureDirectoryExists() {
  const directory = path.dirname(DATA_FILE);

  if (!fs.existsSync(directory)) {
    fs.mkdirSync(directory, {
      recursive: true,
      mode: process.platform === 'win32' ? undefined : 0o700
    });
  }
}

function backupCorruptedFile() {
  if (!fs.existsSync(DATA_FILE)) {
    return;
  }

  const backupPath = `${DATA_FILE}.corrupt.${Date.now()}.bak`;

  try {
    fs.copyFileSync(DATA_FILE, backupPath);
    console.error(`Corrupted data file backed up to: ${backupPath}`);
  } catch (error) {
    logSafeError('Failed to back up corrupted data file', error);
  }
}

function ensureCollections() {
  const requiredCollections = [
    'attackLogs',
    'blockedIPs',
    'whitelistedIPs',
    'attackSignatures',
    'learningModels',
    'alerts'
  ];

  requiredCollections.forEach(collectionName => {
    if (!Array.isArray(data[collectionName])) {
      data[collectionName] = [];
      dirty = true;
    }
  });

  if (!data.metadata || typeof data.metadata !== 'object') {
    data.metadata = {};
    dirty = true;
  }

  if (!data.metadata.schemaVersion || data.metadata.schemaVersion < 2) {
    data.metadata.schemaVersion = 2;
    dirty = true;
  }

  if (!data.metadata.app) {
    data.metadata.app = 'SecureWatch';
    dirty = true;
  }

  if (!data.metadata.createdAt) {
    data.metadata.createdAt = new Date().toISOString();
    dirty = true;
  }

  data.metadata.updatedAt = data.metadata.updatedAt || new Date().toISOString();
}

function load() {
  if (data) {
    return;
  }

  ensureDirectoryExists();

  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      data = JSON.parse(raw);
      console.log('Loaded existing data file.');
    }
  } catch (error) {
    logSafeError('Data file corrupted or unreadable, resetting to defaults', error);
    backupCorruptedFile();
    data = null;
  }

  if (!data) {
    data = clone(defaultData);
    dirty = true;
    save(true);
    console.log('Created new data file with seed data.');
  }

  ensureCollections();

  if (dirty) {
    save(true);
  }

  startAutoSave();
}

function save(force = false) {
  if ((!dirty && !force) || !data) {
    return;
  }

  try {
    ensureDirectoryExists();

    data.metadata = data.metadata || {};
    data.metadata.updatedAt = new Date().toISOString();

    writeJsonAtomicallySync(DATA_FILE, data);

    dirty = false;
  } catch (error) {
    logSafeError('Failed to write data file', error);
  }
}

function startAutoSave() {
  if (saveTimer) {
    return;
  }

  saveTimer = setInterval(() => {
    save(false);
  }, SAVE_INTERVAL_MS);

  if (typeof saveTimer.unref === 'function') {
    saveTimer.unref();
  }
}

function markDirty() {
  dirty = true;
}

function getColl(name) {
  load();

  if (!Array.isArray(data[name])) {
    data[name] = [];
    markDirty();
  }

  return data[name];
}

function getPathValue(obj, key) {
  if (!key.includes('.')) {
    return obj?.[key];
  }

  return key.split('.').reduce((current, part) => {
    if (current === undefined || current === null) {
      return undefined;
    }

    return current[part];
  }, obj);
}

function setPathValue(obj, key, value) {
  if (!key.includes('.')) {
    obj[key] = value;
    return;
  }

  const parts = key.split('.');
  let current = obj;

  parts.slice(0, -1).forEach(part => {
    if (!current[part] || typeof current[part] !== 'object') {
      current[part] = {};
    }

    current = current[part];
  });

  current[parts[parts.length - 1]] = value;
}

function unsetPathValue(obj, key) {
  if (!key.includes('.')) {
    delete obj[key];
    return;
  }

  const parts = key.split('.');
  let current = obj;

  parts.slice(0, -1).forEach(part => {
    if (!current[part] || typeof current[part] !== 'object') {
      current = null;
      return;
    }

    current = current[part];
  });

  if (current) {
    delete current[parts[parts.length - 1]];
  }
}

function matchesCondition(actualValue, condition) {
  if (condition instanceof RegExp) {
    return condition.test(String(actualValue || ''));
  }

  if (
    condition &&
    typeof condition === 'object' &&
    !Array.isArray(condition) &&
    !(condition instanceof Date)
  ) {
    if (condition.$gte !== undefined && !(actualValue >= condition.$gte)) return false;
    if (condition.$lte !== undefined && !(actualValue <= condition.$lte)) return false;
    if (condition.$gt !== undefined && !(actualValue > condition.$gt)) return false;
    if (condition.$lt !== undefined && !(actualValue < condition.$lt)) return false;
    if (condition.$ne !== undefined && actualValue === condition.$ne) return false;

    if (condition.$in !== undefined) {
      if (!Array.isArray(condition.$in)) return false;
      if (!condition.$in.includes(actualValue)) return false;
    }

    if (condition.$nin !== undefined) {
      if (!Array.isArray(condition.$nin)) return false;
      if (condition.$nin.includes(actualValue)) return false;
    }

    if (condition.$exists !== undefined) {
      const exists = actualValue !== undefined && actualValue !== null;
      if (Boolean(condition.$exists) !== exists) return false;
    }

    if (condition.$regex !== undefined) {
      const regex = condition.$regex instanceof RegExp
        ? condition.$regex
        : new RegExp(condition.$regex, condition.$options || 'i');

      if (!regex.test(String(actualValue || ''))) return false;
    }

    return true;
  }

  return actualValue === condition;
}

function matchesQuery(doc, query = {}) {
  if (!query || Object.keys(query).length === 0) {
    return true;
  }

  if (Array.isArray(query.$or)) {
    return query.$or.some(childQuery => matchesQuery(doc, childQuery));
  }

  if (Array.isArray(query.$and)) {
    return query.$and.every(childQuery => matchesQuery(doc, childQuery));
  }

  for (const [key, condition] of Object.entries(query)) {
    if (key === '$or' || key === '$and') {
      continue;
    }

    const actualValue = getPathValue(doc, key);

    if (!matchesCondition(actualValue, condition)) {
      return false;
    }
  }

  return true;
}

function cloneDefaultValue(value) {
  if (typeof value === 'function') {
    return value();
  }

  if (Array.isArray(value) || (value && typeof value === 'object')) {
    return clone(value);
  }

  return value;
}

function applyDefaults(doc, defaults) {
  let changed = false;

  Object.entries(defaults || {}).forEach(([key, value]) => {
    if (doc[key] === undefined) {
      doc[key] = cloneDefaultValue(value);
      changed = true;
    }
  });

  return changed;
}

function stripMethods(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function applyUpdate(target, update = {}) {
  const operatorKeys = Object.keys(update).filter(key => key.startsWith('$'));

  if (operatorKeys.length === 0) {
    Object.entries(update).forEach(([key, value]) => {
      target[key] = value;
    });

    return;
  }

  if (update.$set) {
    Object.entries(update.$set).forEach(([key, value]) => {
      setPathValue(target, key, value);
    });
  }

  if (update.$unset) {
    Object.keys(update.$unset).forEach(key => {
      unsetPathValue(target, key);
    });
  }

  if (update.$inc) {
    Object.entries(update.$inc).forEach(([key, value]) => {
      const current = Number(getPathValue(target, key) || 0);
      setPathValue(target, key, current + Number(value || 0));
    });
  }

  if (update.$push) {
    Object.entries(update.$push).forEach(([key, value]) => {
      const current = getPathValue(target, key);
      const arr = Array.isArray(current) ? current : [];

      arr.push(value);
      setPathValue(target, key, arr);
    });
  }

  if (update.$addToSet) {
    Object.entries(update.$addToSet).forEach(([key, value]) => {
      const current = getPathValue(target, key);
      const arr = Array.isArray(current) ? current : [];

      const serialized = JSON.stringify(value);
      const exists = arr.some(item => JSON.stringify(item) === serialized);

      if (!exists) {
        arr.push(value);
      }

      setPathValue(target, key, arr);
    });
  }
}

class Query {
  constructor(docs) {
    this.docs = docs;
  }

  sort(spec = {}) {
    const sortEntries = Object.entries(spec);

    this.docs = [...this.docs].sort((a, b) => {
      for (const [key, direction] of sortEntries) {
        const av = getPathValue(a, key) ?? '';
        const bv = getPathValue(b, key) ?? '';
        const dir = direction === -1 || direction === 'desc' ? -1 : 1;

        if (av < bv) return -1 * dir;
        if (av > bv) return 1 * dir;
      }

      return 0;
    });

    return this;
  }

  limit(n) {
    const limitValue = Number(n);

    if (Number.isFinite(limitValue) && limitValue >= 0) {
      this.docs = this.docs.slice(0, limitValue);
    }

    return this;
  }

  skip(n) {
    const skipValue = Number(n);

    if (Number.isFinite(skipValue) && skipValue > 0) {
      this.docs = this.docs.slice(skipValue);
    }

    return this;
  }

  exec() {
    return Promise.resolve(this.docs);
  }

  then(onFulfilled, onRejected) {
    return this.exec().then(onFulfilled, onRejected);
  }

  catch(onRejected) {
    return this.exec().catch(onRejected);
  }
}

function groupDocuments(docs, groupStage) {
  const idExpression = groupStage._id;
  const field = typeof idExpression === 'string' && idExpression.startsWith('$')
    ? idExpression.slice(1)
    : idExpression;

  const groups = {};

  docs.forEach(doc => {
    const key = field ? getPathValue(doc, field) ?? 'unknown' : 'all';

    if (!groups[key]) {
      groups[key] = { _id: key };
    }

    Object.entries(groupStage).forEach(([outputKey, expression]) => {
      if (outputKey === '_id') {
        return;
      }

      if (expression && expression.$sum !== undefined) {
        const sumValue = expression.$sum === 1
          ? 1
          : Number(getPathValue(doc, String(expression.$sum).replace(/^\$/, '')) || 0);

        groups[key][outputKey] = Number(groups[key][outputKey] || 0) + sumValue;
      }

      if (expression && expression.$max !== undefined) {
        const value = getPathValue(doc, String(expression.$max).replace(/^\$/, ''));
        groups[key][outputKey] = groups[key][outputKey] === undefined
          ? value
          : Math.max(groups[key][outputKey], value);
      }

      if (expression && expression.$min !== undefined) {
        const value = getPathValue(doc, String(expression.$min).replace(/^\$/, ''));
        groups[key][outputKey] = groups[key][outputKey] === undefined
          ? value
          : Math.min(groups[key][outputKey], value);
      }
    });
  });

  return Object.values(groups);
}

function aggregateCollection(collectionName, pipeline = []) {
  let docs = [...getColl(collectionName)];

  pipeline.forEach(stage => {
    if (stage.$match) {
      docs = docs.filter(doc => matchesQuery(doc, stage.$match));
    }

    if (stage.$group) {
      docs = groupDocuments(docs, stage.$group);
    }

    if (stage.$sort) {
      docs = new Query(docs).sort(stage.$sort).docs;
    }

    if (stage.$limit !== undefined) {
      docs = new Query(docs).limit(stage.$limit).docs;
    }

    if (stage.$skip !== undefined) {
      docs = new Query(docs).skip(stage.$skip).docs;
    }
  });

  return docs;
}

function wrapDoc(doc, collectionName, defaults) {
  if (!doc) {
    return null;
  }

  if (applyDefaults(doc, defaults)) {
    markDirty();
  }

  doc.save = async function saveDocument() {
    const arr = getColl(collectionName);
    const index = arr.findIndex(item => item._id === this._id);
    const snapshot = stripMethods(this);

    if (!snapshot._id) {
      snapshot._id = generateId();
    }

    if (index >= 0) {
      arr[index] = snapshot;
    } else {
      arr.push(snapshot);
    }

    markDirty();
    return this;
  };

  doc.delete = async function deleteDocument() {
    const arr = getColl(collectionName);
    const index = arr.findIndex(item => item._id === this._id);

    if (index >= 0) {
      arr.splice(index, 1);
      markDirty();
    }
  };

  return doc;
}

function createModel(collectionName, defaults = {}) {
  class Model {
    constructor(doc = {}) {
      const id = doc._id || generateId();

      Object.assign(this, { _id: id }, doc);
      applyDefaults(this, defaults);
    }

    async save() {
      const arr = getColl(collectionName);
      const index = arr.findIndex(item => item._id === this._id);
      const snapshot = stripMethods(this);

      if (index >= 0) {
        arr[index] = snapshot;
      } else {
        arr.push(snapshot);
      }

      markDirty();
      return this;
    }

    async delete() {
      const arr = getColl(collectionName);
      const index = arr.findIndex(item => item._id === this._id);

      if (index >= 0) {
        arr.splice(index, 1);
        markDirty();
      }
    }
  }

  Model.find = (query = {}) => {
    const docs = getColl(collectionName)
      .filter(doc => matchesQuery(doc, query))
      .map(doc => {
        if (applyDefaults(doc, defaults)) {
          markDirty();
        }

        return doc;
      });

    return new Query(docs);
  };

  Model.findOne = async (query = {}) => {
    const doc = getColl(collectionName).find(item => matchesQuery(item, query));
    return wrapDoc(doc, collectionName, defaults);
  };

  Model.findById = async (id) => {
    const doc = getColl(collectionName).find(item => item._id === id);
    return wrapDoc(doc, collectionName, defaults);
  };

  Model.countDocuments = async (query = {}) => {
    return getColl(collectionName).filter(doc => matchesQuery(doc, query)).length;
  };

  Model.findOneAndUpdate = async (query, update, options = {}) => {
    const arr = getColl(collectionName);
    const index = arr.findIndex(item => matchesQuery(item, query));

    if (index === -1) {
      if (options.upsert) {
        const created = new Model({
          ...query,
          ...(update.$set || update)
        });

        await created.save();
        return created;
      }

      return null;
    }

    applyUpdate(arr[index], update);
    applyDefaults(arr[index], defaults);
    markDirty();

    return wrapDoc(arr[index], collectionName, defaults);
  };

  Model.findOneAndDelete = async (query) => {
    const arr = getColl(collectionName);
    const index = arr.findIndex(item => matchesQuery(item, query));

    if (index === -1) {
      return null;
    }

    const deleted = arr[index];
    arr.splice(index, 1);
    markDirty();

    return wrapDoc(deleted, collectionName, defaults);
  };

  Model.deleteMany = async (query = {}) => {
    const arr = getColl(collectionName);
    const before = arr.length;
    const remaining = arr.filter(item => !matchesQuery(item, query));

    data[collectionName] = remaining;
    const deletedCount = before - remaining.length;

    if (deletedCount > 0) {
      markDirty();
    }

    return { deletedCount };
  };

  Model.aggregate = async (pipeline = []) => {
    return aggregateCollection(collectionName, pipeline);
  };

  Model.create = async (doc = {}) => {
    const item = new Model(doc);
    await item.save();
    return item;
  };

  return Model;
}

function getDataSnapshot() {
  load();
  return clone(data);
}

function resetData() {
  data = clone(defaultData);
  dirty = true;
  save(true);
  return getDataSnapshot();
}

process.on('exit', () => {
  save(true);
});

process.on('SIGINT', () => {
  save(true);
  process.exit(0);
});

process.on('SIGTERM', () => {
  save(true);
  process.exit(0);
});

module.exports = {
  createModel,
  save,
  load,
  getColl,
  markDirty,
  getDataSnapshot,
  resetData,
  matchesQuery
};