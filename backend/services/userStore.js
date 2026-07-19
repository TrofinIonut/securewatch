const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const USERS_FILE = path.join(DATA_DIR, 'securewatch-users.json');

const VALID_ROLES = ['admin', 'analyst', 'viewer'];

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, {
      recursive: true
    });
  }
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

function hashPassword(password, salt = null) {
  const passwordValue = String(password || '');

  if (!passwordValue) {
    throw new Error('Password is required.');
  }

  const finalSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto
    .pbkdf2Sync(passwordValue, finalSalt, 100000, 64, 'sha512')
    .toString('hex');

  return {
    salt: finalSalt,
    hash
  };
}

function verifyPassword(password, user) {
  if (!user) {
    return false;
  }

  const passwordValue = String(password || '');

  if (!passwordValue) {
    return false;
  }

  if (user.passwordHash && user.passwordSalt) {
    const hashed = hashPassword(passwordValue, user.passwordSalt);

    return crypto.timingSafeEqual(
      Buffer.from(hashed.hash, 'hex'),
      Buffer.from(user.passwordHash, 'hex')
    );
  }

  if (user.password && typeof user.password === 'string') {
    return user.password === passwordValue;
  }

  return false;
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
  const adminPassword = process.env.SECUREWATCH_ADMIN_PASSWORD || 'admin123';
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

  fs.writeFileSync(
    USERS_FILE,
    JSON.stringify(store, null, 2),
    'utf8'
  );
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
  const password = String(input.password || '').trim();
  const name = String(input.name || username).trim();
  const role = normalizeRole(input.role);
  const isActive = input.isActive !== false;

  if (!username) {
    throw new Error('Username is required.');
  }

  if (!password) {
    throw new Error('Password is required.');
  }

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

  if (updates.name !== undefined) {
    user.name = String(updates.name || user.username).trim();
  }

  if (updates.role !== undefined) {
    user.role = normalizeRole(updates.role);
  }

  if (updates.isActive !== undefined) {
    user.isActive = Boolean(updates.isActive);
  }

  if (updates.password || updates.newPassword) {
    const passwordValue = updates.newPassword || updates.password;
    const passwordData = hashPassword(passwordValue);

    user.passwordHash = passwordData.hash;
    user.passwordSalt = passwordData.salt;
    delete user.password;
    user.passwordChangedAt = nowIso();
  }

  user.updatedAt = nowIso();

  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function resetUserPassword(username, newPassword) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    throw new Error('User not found.');
  }

  const user = store.users[index];
  const passwordData = hashPassword(newPassword);

  user.passwordHash = passwordData.hash;
  user.passwordSalt = passwordData.salt;
  delete user.password;
  user.passwordChangedAt = nowIso();
  user.updatedAt = nowIso();
  user.failedLoginCount = 0;

  store.users[index] = user;
  saveStore(store);

  return sanitizeUser(user);
}

function deleteUser(username) {
  const normalizedUsername = normalizeUsername(username);

  if (normalizedUsername === 'admin') {
    throw new Error('The default admin user cannot be deleted.');
  }

  const store = loadStore();
  const index = findUserIndex(store, normalizedUsername);

  if (index === -1) {
    throw new Error('User not found.');
  }

  const [deletedUser] = store.users.splice(index, 1);
  saveStore(store);

  return sanitizeUser(deletedUser);
}

function recordSuccessfulLogin(username) {
  const store = loadStore();
  const index = findUserIndex(store, username);

  if (index === -1) {
    return null;
  }

  const user = store.users[index];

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

  if (!user) {
    return null;
  }

  if (user.isActive === false) {
    return null;
  }

  if (!verifyPassword(password, user)) {
    recordFailedLogin(username);
    return null;
  }

  return recordSuccessfulLogin(username);
}

function ensureDefaultAdmin() {
  const store = loadStore();
  const adminUsername = normalizeUsername(process.env.SECUREWATCH_ADMIN_USERNAME || 'admin');
  const existingAdminIndex = findUserIndex(store, adminUsername);

  if (existingAdminIndex !== -1) {
    return sanitizeUser(store.users[existingAdminIndex]);
  }

  const adminPassword = process.env.SECUREWATCH_ADMIN_PASSWORD || 'admin123';
  const passwordData = hashPassword(adminPassword);
  const timestamp = nowIso();

  const admin = {
    username: adminUsername,
    name: 'Security Administrator',
    role: 'admin',
    isActive: true,
    passwordHash: passwordData.hash,
    passwordSalt: passwordData.salt,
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

  loadStore,
  saveStore,

  hashPassword,
  verifyPassword,
  sanitizeUser,

  ensureDefaultAdmin,

  listUsers,
  getUser,
  getUserByUsername,
  createUser,
  updateUser,
  deleteUser,

  resetUserPassword,

  recordSuccessfulLogin,
  recordFailedLogin,
  authenticateUser
};