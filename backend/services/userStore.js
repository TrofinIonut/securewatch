const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { writeJsonAtomicallySync } = require('./atomicJsonFile');

const DATA_DIR = path.join(__dirname, '..', 'data');
const USERS_FILE = path.join(DATA_DIR, 'securewatch-users.json');

const VALID_ROLES = ['admin', 'analyst', 'viewer'];
const PASSWORD_HASH_ITERATIONS = 220000;
const LEGACY_PASSWORD_HASH_ITERATIONS = 100000;
const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_MAX_BYTES = 1024;
const DUMMY_PASSWORD = 'securewatch-dummy-account-password';
const DUMMY_SALT = '73656375726577617463682d64756d6d79';
let dataDirectoryInitialized = false;

function ensureDataDir() {
  if (dataDirectoryInitialized) {
    return;
  }
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, {
      recursive: true,
      mode: process.platform === 'win32' ? undefined : 0o700
    });
  }

  if (process.platform !== 'win32') {
    fs.chmodSync(DATA_DIR, 0o700);
  }

  dataDirectoryInitialized = true;
}

function nowIso() {
  return new Date().toISOString();
}

function normalizeUsername(username) {
  return String(username || '').trim().toLowerCase();
}

function normalizeRole(role) {
  const normalized = String(role || 'viewer').trim().toLowerCase();

  if (VALID_ROLES.includes(normalized)) {
    return normalized;
  }

  return 'viewer';
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH) {
    throw new Error(`Password must contain at least ${PASSWORD_MIN_LENGTH} characters.`);
  }

  if (Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES) {
    throw new Error(`Password must not exceed ${PASSWORD_MAX_BYTES} UTF-8 bytes.`);
  }

  return password;
}

function hashPassword(password, salt = null) {
  const passwordValue = validatePassword(String(password ?? ''));
  const finalSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto
    .pbkdf2Sync(passwordValue, finalSalt, PASSWORD_HASH_ITERATIONS, 64, 'sha512')
    .toString('hex');

  return {
    salt: finalSalt,
    hash,
    iterations: PASSWORD_HASH_ITERATIONS,
    algorithm: 'pbkdf2-sha512'
  };
}

function verifyPassword(password, user) {
  if (
    !user ||
    typeof password !== 'string' ||
    password.length === 0 ||
    Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES
  ) {
    return false;
  }

  if (user.passwordHash && user.passwordSalt) {
    const expectedHex = String(user.passwordHash);
    if (!/^[a-f0-9]{128}$/i.test(expectedHex)) {
      return false;
    }

    const configuredIterations = Number(
      user.passwordHashIterations || LEGACY_PASSWORD_HASH_ITERATIONS
    );
    const allowedIterations = new Set([
      LEGACY_PASSWORD_HASH_ITERATIONS,
      PASSWORD_HASH_ITERATIONS
    ]);

    if (!allowedIterations.has(configuredIterations)) {
      return false;
    }

    try {
      const expected = Buffer.from(expectedHex, 'hex');
      const actual = crypto.pbkdf2Sync(
        password,
        String(user.passwordSalt),
        configuredIterations,
        expected.length,
        'sha512'
      );

      return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
    } catch (error) {
      return false;
    }
  }

  if (user.password && typeof user.password === 'string') {
    const supplied = Buffer.from(password, 'utf8');
    const stored = Buffer.from(user.password, 'utf8');

    if (supplied.length !== stored.length) {
      return false;
    }

    return crypto.timingSafeEqual(supplied, stored);
  }

  return false;
}

const DUMMY_PASSWORD_RECORD = (() => {
  const data = crypto.pbkdf2Sync(
    DUMMY_PASSWORD,
    DUMMY_SALT,
    PASSWORD_HASH_ITERATIONS,
    64,
    'sha512'
  );

  return {
    passwordHash: data.toString('hex'),
    passwordSalt: DUMMY_SALT,
    passwordHashIterations: PASSWORD_HASH_ITERATIONS
  };
})();

function needsPasswordRehash(user) {
  if (!user?.passwordHash || !user?.passwordSalt) {
    return Boolean(user?.password);
  }

  return Number(user.passwordHashIterations || LEGACY_PASSWORD_HASH_ITERATIONS) < PASSWORD_HASH_ITERATIONS;
}

function sanitizeUser(user) {
  if (!user) {
    return null;
  }

  const {
    password,
    passwordHash,
    passwordSalt,
    ...safeUser
  } = user;

  return {
    username: safeUser.username,
    name: safeUser.name || safeUser.username,
    role: normalizeRole(safeUser.role),
    isActive: safeUser.isActive !== false,
    createdAt: safeUser.createdAt || null,
    updatedAt: safeUser.updatedAt || null,
    lastLoginAt: safeUser.lastLoginAt || null,
    failedLoginCount: Number(safeUser.failedLoginCount || 0),
    passwordChangedAt: safeUser.passwordChangedAt || null
  };
}

function createDefaultUsers() {
  const adminUsername = normalizeUsername(process.env.SECUREWATCH_ADMIN_USERNAME || 'admin');
  const adminPassword = process.env.SECUREWATCH_ADMIN_PASSWORD;
  if (!adminPassword) {
    throw new Error('SECUREWATCH_ADMIN_PASSWORD must be set before the administrator account can be initialized.');
  }
  const adminHash = hashPassword(adminPassword);

  return {
    users: [
      {
        username: adminUsername,
        name: 'Security Administrator',
        role: 'admin',
        isActive: true,
        passwordHash: adminHash.hash,
        passwordSalt: adminHash.salt,
        passwordHashIterations: adminHash.iterations,
        passwordHashAlgorithm: adminHash.algorithm,
        tokenVersion: 1,
        createdAt: nowIso(),
        updatedAt: nowIso(),
        lastLoginAt: null,
        failedLoginCount: 0,
        passwordChangedAt: nowIso()
      }
    ]
  };
}

function loadStore() {
  ensureDataDir();

  if (!fs.existsSync(USERS_FILE)) {
    const initialStore = createDefaultUsers();
    saveStore(initialStore);
    return initialStore;
  }

  try {
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    const parsed = JSON.parse(raw);

    if (!parsed || !Array.isArray(parsed.users)) {
      const repaired = createDefaultUsers();
      saveStore(repaired);
      return repaired;
    }

    return parsed;
  } catch (error) {
    const backupPath = `${USERS_FILE}.broken-${Date.now()}.bak`;

    try {
      fs.copyFileSync(USERS_FILE, backupPath);
    } catch (backupError) {
      // Ignore backup failure.
    }

    const repaired = createDefaultUsers();
    saveStore(repaired);
    return repaired;
  }
}

function saveStore(store) {
  ensureDataDir();

  writeJsonAtomicallySync(USERS_FILE, store);
}

function findUserIndex(store, username) {
  const normalizedUsername = normalizeUsername(username);

  return store.users.findIndex(user => normalizeUsername(user.username) === normalizedUsername);
}

function getUser(username) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    return null;
  }

  return store.users[index];
}

function getUserByUsername(username) {
  return getUser(username);
}

function listUsers() {
  const store = loadStore();

  return store.users
    .map(sanitizeUser)
    .sort((a, b) => a.username.localeCompare(b.username));
}

function createUser(input = {}) {
  const username = normalizeUsername(input.username);
  const password = String(input.password ?? '');
  const name = String(input.name || username).trim();
  const role = normalizeRole(input.role);
  const isActive = input.isActive !== false;

  if (!username) {
    throw new Error('Username is required.');
  }

  validatePassword(password);

  const store = loadStore();

  if (findUserIndex(store, username) !== -1) {
    throw new Error('User already exists.');
  }

  const passwordData = hashPassword(password);
  const timestamp = nowIso();

  const user = {
    username,
    name,
    role,
    isActive,
    passwordHash: passwordData.hash,
    passwordSalt: passwordData.salt,
    passwordHashIterations: passwordData.iterations,
    passwordHashAlgorithm: passwordData.algorithm,
    tokenVersion: 1,
    createdAt: timestamp,
    updatedAt: timestamp,
    lastLoginAt: null,
    failedLoginCount: 0,
    passwordChangedAt: timestamp
  };

  store.users.push(user);
  saveStore(store);

  return sanitizeUser(user);
}

function updateUser(username, updates = {}) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    throw new Error('User not found.');
  }

  const user = store.users[index];
  const oldRole = normalizeRole(user.role);
  const oldActive = user.isActive !== false;
  let invalidateSessions = false;

  if (updates.name !== undefined) {
    user.name = String(updates.name || user.username).trim();
  }

  if (updates.role !== undefined) {
    user.role = normalizeRole(updates.role);
    invalidateSessions = invalidateSessions || user.role !== oldRole;
  }

  if (updates.isActive !== undefined) {
    user.isActive = Boolean(updates.isActive);
    invalidateSessions = invalidateSessions || user.isActive !== oldActive;
  }

  if (updates.password || updates.newPassword) {
    const passwordValue = String(updates.newPassword || updates.password || '');
    validatePassword(passwordValue);
    const passwordData = hashPassword(passwordValue);

    user.passwordHash = passwordData.hash;
    user.passwordSalt = passwordData.salt;
    user.passwordHashIterations = passwordData.iterations;
    user.passwordHashAlgorithm = passwordData.algorithm;
    delete user.password;
    user.passwordChangedAt = nowIso();
    invalidateSessions = true;
  }

  if (oldRole === 'admin' && (user.role !== 'admin' || user.isActive === false)) {
    const anotherActiveAdmin = store.users.some((candidate, candidateIndex) =>
      candidateIndex !== index &&
      normalizeRole(candidate.role) === 'admin' &&
      candidate.isActive !== false
    );

    if (!anotherActiveAdmin) {
      throw new Error('At least one active administrator must remain.');
    }
  }

  user.tokenVersion = Math.max(1, Number(user.tokenVersion) || 1);
  if (invalidateSessions) {
    user.tokenVersion += 1;
  }

  user.updatedAt = nowIso();
  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function resetUserPassword(username, newPassword) {
  const passwordValue = String(newPassword ?? '');
  validatePassword(passwordValue);

  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    throw new Error('User not found.');
  }

  const user = store.users[index];
  const passwordData = hashPassword(passwordValue);

  user.passwordHash = passwordData.hash;
  user.passwordSalt = passwordData.salt;
  user.passwordHashIterations = passwordData.iterations;
  user.passwordHashAlgorithm = passwordData.algorithm;
  delete user.password;
  user.passwordChangedAt = nowIso();
  user.updatedAt = nowIso();
  user.failedLoginCount = 0;
  user.tokenVersion = Math.max(1, Number(user.tokenVersion) || 1) + 1;

  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function revokeUserSessions(username) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    return null;
  }

  const user = store.users[index];
  user.tokenVersion = Math.max(1, Number(user.tokenVersion) || 1) + 1;
  user.updatedAt = nowIso();
  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function deleteUser(username) {
  const normalizedUsername = normalizeUsername(username);

  const protectedAdminUsername = normalizeUsername(process.env.SECUREWATCH_ADMIN_USERNAME || 'admin');
  if (normalizedUsername === protectedAdminUsername) {
    throw new Error('The configured administrator account cannot be deleted.');
  }

  const store = loadStore();
  const index = findUserIndex(store, normalizedUsername);

  if (index === -1) {
    throw new Error('User not found.');
  }

  const targetUser = store.users[index];
  if (normalizeRole(targetUser.role) === 'admin' && targetUser.isActive !== false) {
    const anotherActiveAdmin = store.users.some((candidate, candidateIndex) =>
      candidateIndex !== index &&
      normalizeRole(candidate.role) === 'admin' &&
      candidate.isActive !== false
    );
    if (!anotherActiveAdmin) {
      throw new Error('At least one active administrator must remain.');
    }
  }

  const [deletedUser] = store.users.splice(index, 1);
  saveStore(store);

  return sanitizeUser(deletedUser);
}

function recordSuccessfulLogin(username, password = '') {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    return null;
  }

  const user = store.users[index];

  if (password && needsPasswordRehash(user)) {
    const passwordData = hashPassword(password);
    user.passwordHash = passwordData.hash;
    user.passwordSalt = passwordData.salt;
    user.passwordHashIterations = passwordData.iterations;
    user.passwordHashAlgorithm = passwordData.algorithm;
    delete user.password;
  }

  user.tokenVersion = Math.max(1, Number(user.tokenVersion) || 1);
  user.lastLoginAt = nowIso();
  user.updatedAt = nowIso();
  user.failedLoginCount = 0;

  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function recordFailedLogin(username) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    return null;
  }

  const user = store.users[index];

  user.failedLoginCount = Number(user.failedLoginCount || 0) + 1;
  user.updatedAt = nowIso();

  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function authenticateUser(username, password) {
  const user = getUser(username);

  if (!user || user.isActive === false) {
    verifyPassword(String(password || 'not-a-valid-password'), DUMMY_PASSWORD_RECORD);
    return null;
  }

  if (!verifyPassword(String(password || ''), user)) {
    recordFailedLogin(username);
    return null;
  }

  return recordSuccessfulLogin(username, password);
}

function ensureDefaultAdmin() {
  const store = loadStore();
  const adminUsername = normalizeUsername(process.env.SECUREWATCH_ADMIN_USERNAME || 'admin');
  const existingAdminIndex = findUserIndex(store, adminUsername);

  if (existingAdminIndex !== -1) {
    const existingAdmin = store.users[existingAdminIndex];
    let changed = false;
    if (!Number.isSafeInteger(Number(existingAdmin.tokenVersion)) || Number(existingAdmin.tokenVersion) < 1) {
      existingAdmin.tokenVersion = 1;
      changed = true;
    }
    if (changed) {
      store.users[existingAdminIndex] = existingAdmin;
      saveStore(store);
    }
    return sanitizeUser(existingAdmin);
  }

  const adminPassword = process.env.SECUREWATCH_ADMIN_PASSWORD;
  if (!adminPassword) {
    throw new Error('SECUREWATCH_ADMIN_PASSWORD must be set before the administrator account can be initialized.');
  }
  const passwordData = hashPassword(adminPassword);
  const timestamp = nowIso();

  const admin = {
    username: adminUsername,
    name: 'Security Administrator',
    role: 'admin',
    isActive: true,
    passwordHash: passwordData.hash,
    passwordSalt: passwordData.salt,
    passwordHashIterations: passwordData.iterations,
    passwordHashAlgorithm: passwordData.algorithm,
    tokenVersion: 1,
    createdAt: timestamp,
    updatedAt: timestamp,
    lastLoginAt: null,
    failedLoginCount: 0,
    passwordChangedAt: timestamp
  };

  store.users.push(admin);
  saveStore(store);

  return sanitizeUser(admin);
}

module.exports = {
  USERS_FILE,
  VALID_ROLES,
  PASSWORD_HASH_ITERATIONS,
  PASSWORD_MIN_LENGTH,
  PASSWORD_MAX_BYTES,

  loadStore,
  saveStore,

  hashPassword,
  verifyPassword,
  validatePassword,
  sanitizeUser,

  ensureDefaultAdmin,

  listUsers,
  getUser,
  getUserByUsername,
  createUser,
  updateUser,
  deleteUser,

  resetUserPassword,
  revokeUserSessions,

  recordSuccessfulLogin,
  recordFailedLogin,
  authenticateUser
};