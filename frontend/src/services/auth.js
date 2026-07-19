import {
  normalizeRole,
  hasRole,
  canAccessPage,
  canPerformAction,
  ROLES
} from './permissions';

const API_BASE_URL = process.env.REACT_APP_API_BASE_URL || 'http://localhost:5000/api';

const AUTH_TOKEN_KEY = 'securewatch-auth-token';
const AUTH_USER_KEY = 'securewatch-auth-user';
const AUTH_EXPIRES_KEY = 'securewatch-auth-expires';

function safeJsonParse(value, fallback = null) {
  try {
    return JSON.parse(value);
  } catch (error) {
    return fallback;
  }
}

function isBrowserStorageAvailable() {
  return typeof window !== 'undefined' && Boolean(window.localStorage);
}

function notifyAuthChanged() {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('securewatch-auth-changed'));
  }
}

function normalizeUser(user) {
  if (!user || typeof user !== 'object') {
    return null;
  }

  return {
    ...user,
    role: normalizeRole(user.role || ROLES.VIEWER)
  };
}

function getStorageValue(key) {
  if (!isBrowserStorageAvailable()) {
    return null;
  }

  return window.localStorage.getItem(key);
}

function setStorageValue(key, value) {
  if (!isBrowserStorageAvailable()) {
    return;
  }

  window.localStorage.setItem(key, value);
}

function removeStorageValue(key) {
  if (!isBrowserStorageAvailable()) {
    return;
  }

  window.localStorage.removeItem(key);
}

function getStoredExpiry() {
  const raw = getStorageValue(AUTH_EXPIRES_KEY);

  if (!raw) {
    return null;
  }

  const timestamp = Number(raw);

  if (Number.isNaN(timestamp)) {
    return null;
  }

  return timestamp;
}

function isExpired() {
  const expiresAt = getStoredExpiry();

  if (!expiresAt) {
    return false;
  }

  return Date.now() > expiresAt;
}

export function getAuthToken() {
  if (isExpired()) {
    clearStoredAuth();
    return null;
  }

  return getStorageValue(AUTH_TOKEN_KEY);
}

export function getToken() {
  return getAuthToken();
}

export function getStoredUser() {
  if (isExpired()) {
    clearStoredAuth();
    return null;
  }

  const raw = getStorageValue(AUTH_USER_KEY);

  if (!raw) {
    return null;
  }

  return normalizeUser(safeJsonParse(raw, null));
}

export function getUser() {
  return getStoredUser();
}

export function getStoredAuth() {
  const token = getAuthToken();
  const user = getStoredUser();
  const expiresAt = getStoredExpiry();

  if (!token || !user) {
    return null;
  }

  return {
    token,
    user,
    expiresAt
  };
}

export function isAuthenticated() {
  return Boolean(getAuthToken() && getStoredUser());
}

export function getCurrentRole() {
  const user = getStoredUser();

  return normalizeRole(user?.role || ROLES.VIEWER);
}

export function currentUserHasRole(requiredRole) {
  return hasRole(getCurrentRole(), requiredRole);
}

export function currentUserCanAccessPage(pageKey) {
  return canAccessPage(getCurrentRole(), pageKey);
}

export function currentUserCanPerformAction(actionKey) {
  return canPerformAction(getCurrentRole(), actionKey);
}

export function saveAuth(authData) {
  const token = authData?.token;
  const user = normalizeUser(authData?.user);
  const expiresAt =
    authData?.expiresAt ||
    authData?.expires_at ||
    authData?.expires ||
    null;

  if (!token || !user) {
    throw new Error('Invalid authentication response.');
  }

  setStorageValue(AUTH_TOKEN_KEY, token);
  setStorageValue(AUTH_USER_KEY, JSON.stringify(user));

  if (expiresAt) {
    const expiryTimestamp = typeof expiresAt === 'number'
      ? expiresAt
      : new Date(expiresAt).getTime();

    if (!Number.isNaN(expiryTimestamp)) {
      setStorageValue(AUTH_EXPIRES_KEY, String(expiryTimestamp));
    }
  }

  notifyAuthChanged();

  return {
    token,
    user,
    expiresAt: getStoredExpiry()
  };
}

export function clearStoredAuth() {
  removeStorageValue(AUTH_TOKEN_KEY);
  removeStorageValue(AUTH_USER_KEY);
  removeStorageValue(AUTH_EXPIRES_KEY);
  notifyAuthChanged();
}

export function configureAuthHeader(apiClient) {
  if (!apiClient || !apiClient.interceptors) {
    return apiClient;
  }

  apiClient.interceptors.request.use(config => {
    const token = getAuthToken();

    if (token) {
      config.headers = config.headers || {};
      config.headers.Authorization = `Bearer ${token}`;
    }

    return config;
  });

  apiClient.interceptors.response.use(
    response => response,
    error => {
      const status = error?.response?.status;

      if (status === 401) {
        clearStoredAuth();
      }

      return Promise.reject(error);
    }
  );

  return apiClient;
}

async function requestAuth(endpoint, options = {}) {
  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {})
    }
  });

  let data = null;

  try {
    data = await response.json();
  } catch (error) {
    data = null;
  }

  if (!response.ok) {
    const message =
      data?.message ||
      data?.error ||
      `Request failed with status ${response.status}`;

    throw new Error(message);
  }

  return data;
}

export async function login(username, password) {
  const data = await requestAuth('/auth/login', {
    method: 'POST',
    body: JSON.stringify({
      username,
      password
    })
  });

  return saveAuth(data);
}

export async function me() {
  const token = getAuthToken();

  if (!token) {
    throw new Error('Not authenticated.');
  }

  const data = await requestAuth('/auth/me', {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  if (data?.user) {
    const stored = getStoredAuth();

    if (stored?.token) {
      saveAuth({
        token: stored.token,
        user: data.user,
        expiresAt: stored.expiresAt
      });
    }
  }

  return data;
}

export async function logout() {
  const token = getAuthToken();

  if (token) {
    try {
      await requestAuth('/auth/logout', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`
        }
      });
    } catch (error) {
      // Logout should still clear the local session even if the server request fails.
    }
  }

  clearStoredAuth();

  return {
    success: true
  };
}

export const authApi = {
  login,
  me,
  logout
};

const authService = {
  AUTH_TOKEN_KEY,
  AUTH_USER_KEY,
  AUTH_EXPIRES_KEY,

  login,
  me,
  logout,

  authApi,

  getAuthToken,
  getToken,
  getStoredUser,
  getUser,
  getStoredAuth,
  getCurrentRole,
  isAuthenticated,

  currentUserHasRole,
  currentUserCanAccessPage,
  currentUserCanPerformAction,

  saveAuth,
  clearStoredAuth,
  configureAuthHeader
};

export default authService;