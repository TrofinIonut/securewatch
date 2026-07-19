import axios from 'axios';

const AUTH_TOKEN_KEY = 'securewatch-auth-token';
const AUTH_USER_KEY = 'securewatch-auth-user';
const AUTH_EXPIRES_KEY = 'securewatch-auth-expires';

function getBrowserOrigin() {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin;
  }

  return 'http://localhost:5000';
}

function resolveApiBaseUrl() {
  const configured = process.env.REACT_APP_API_BASE_URL || 'http://localhost:5000/api';

  if (
    !configured ||
    configured === 'same-origin' ||
    configured === 'self' ||
    configured === '/'
  ) {
    return `${getBrowserOrigin()}/api`;
  }

  return configured;
}

function resolveBackendBaseUrl() {
  const configured =
    process.env.REACT_APP_BACKEND_URL ||
    process.env.REACT_APP_SOCKET_URL ||
    '';

  if (
    !configured ||
    configured === 'same-origin' ||
    configured === 'self' ||
    configured === '/'
  ) {
    return getBrowserOrigin();
  }

  if (configured.endsWith('/api')) {
    return configured.slice(0, -4);
  }

  return configured;
}

export const API_BASE_URL = resolveApiBaseUrl();
export const BACKEND_BASE_URL = resolveBackendBaseUrl();
function createSecureWatchExportUrl(path, params = {}) {
  const normalizedPath = String(path || '').startsWith('/')
    ? String(path || '')
    : `/${path}`;

  const baseUrl = API_BASE_URL.endsWith('/')
    ? API_BASE_URL.slice(0, -1)
    : API_BASE_URL;

  const url = new URL(`${baseUrl}${normalizedPath}`, getBrowserOrigin());

  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(key, String(value));
    }
  });

  return url.toString();
}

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

function clearAuthStorage() {
  if (!isBrowserStorageAvailable()) {
    return;
  }

  window.localStorage.removeItem(AUTH_TOKEN_KEY);
  window.localStorage.removeItem(AUTH_USER_KEY);
  window.localStorage.removeItem(AUTH_EXPIRES_KEY);

  window.dispatchEvent(new CustomEvent('securewatch-auth-changed'));
}

function getStoredToken() {
  if (!isBrowserStorageAvailable()) {
    return null;
  }

  const expiresRaw = window.localStorage.getItem(AUTH_EXPIRES_KEY);

  if (expiresRaw) {
    const expiresAt = Number(expiresRaw);

    if (!Number.isNaN(expiresAt) && Date.now() > expiresAt) {
      clearAuthStorage();
      return null;
    }
  }

  return window.localStorage.getItem(AUTH_TOKEN_KEY);
}

export function getCurrentAuthUser() {
  if (!isBrowserStorageAvailable()) {
    return null;
  }

  const raw = window.localStorage.getItem(AUTH_USER_KEY);

  return safeJsonParse(raw, null);
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: 30000,
  headers: {
    Accept: 'application/json'
  }
});

apiClient.interceptors.request.use(
  config => {
    const token = getStoredToken();

    config.headers = config.headers || {};
    config.securewatchAuthTokenAtRequest = token || null;

    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }

    if (!(config.data instanceof FormData) && !config.headers['Content-Type']) {
      config.headers['Content-Type'] = 'application/json';
    }

    return config;
  },
  error => Promise.reject(error)
);

apiClient.interceptors.response.use(
  response => response,
  error => {
    const status = error?.response?.status;
    const requestUrl = String(error?.config?.url || '');
    const requestToken = error?.config?.securewatchAuthTokenAtRequest || null;
    const currentToken = getStoredToken();

    const requestHadAuth = Boolean(requestToken);
    const isLoginRequest = requestUrl.includes('/auth/login');

    if (
      status === 401 &&
      requestHadAuth &&
      currentToken &&
      currentToken === requestToken &&
      !isLoginRequest
    ) {
      clearAuthStorage();
    }

    return Promise.reject(error);
  }
);

export function normalizeListResponse(data, keys = []) {
  if (Array.isArray(data)) {
    return data;
  }

  if (!data || typeof data !== 'object') {
    return [];
  }

  for (const key of keys) {
    if (Array.isArray(data[key])) {
      return data[key];
    }
  }

  const commonKeys = [
    'data',
    'items',
    'results',
    'logs',
    'alerts',
    'users',
    'blockedIPs',
    'blockedIps',
    'whitelist',
    'signatures',
    'integrations',
    'audit',
    'events'
  ];

  for (const key of commonKeys) {
    if (Array.isArray(data[key])) {
      return data[key];
    }
  }

  return [];
}

export function normalizeArrayResponse(data, keys = []) {
  return normalizeListResponse(data, keys);
}

export function normalizeStatsResponse(data) {
  if (!data || typeof data !== 'object') {
    return {};
  }

  if (data.stats && typeof data.stats === 'object') {
    return data.stats;
  }

  if (data.data && typeof data.data === 'object' && !Array.isArray(data.data)) {
    return data.data;
  }

  return data;
}

export function normalizeSimulatorResponse(data) {
  if (!data || typeof data !== 'object') {
    return {
      success: false,
      results: []
    };
  }

  return data;
}

export function formatApiError(error) {
  const responseData = error?.response?.data;

  return {
    status: error?.response?.status || null,
    message:
      responseData?.message ||
      responseData?.error ||
      error?.message ||
      'Request failed.',
    details: responseData || null
  };
}

function extractData(response) {
  return response.data;
}

export const securityApi = {
  getCsvExportUrl(params = {}) {
    const query = new URLSearchParams();

    Object.entries(params || {}).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        query.set(key, String(value));
      }
    });

    const base = API_BASE_URL.endsWith('/')
      ? API_BASE_URL.slice(0, -1)
      : API_BASE_URL;
    const suffix = query.toString() ? `?${query.toString()}` : '';

    return `${base}/security/export/csv${suffix}`;
  },

  getJsonExportUrl(params = {}) {
    const query = new URLSearchParams();

    Object.entries(params || {}).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        query.set(key, String(value));
      }
    });

    const base = API_BASE_URL.endsWith('/')
      ? API_BASE_URL.slice(0, -1)
      : API_BASE_URL;
    const suffix = query.toString() ? `?${query.toString()}` : '';

    return `${base}/security/export/json${suffix}`;
  },

  async getStats() {
    const response = await apiClient.get('/security/stats');
    return normalizeStatsResponse(response.data);
  },

  async getRecentLogs(limit = 10) {
    const response = await apiClient.get('/security/recent', {
      params: { limit }
    });
    return response.data;
  },

  async getLogs(params = {}) {
    const response = await apiClient.get('/security/logs', {
      params
    });
    return response.data;
  },

  async getLogById(id) {
    const response = await apiClient.get(`/security/logs/${id}`);
    return response.data;
  },

  async getIncidentById(id) {
    const response = await apiClient.get(`/security/incidents/${id}`);
    return response.data;
  },

  async getSystemHealth() {
    const response = await apiClient.get('/security/system-health');
    return response.data;
  },

  async getDetectionMatrix() {
    const response = await apiClient.get('/security/detection-matrix');
    return response.data;
  },

  async getBlockedIPs(params = {}) {
    const response = await apiClient.get('/security/blocked-ips', {
      params
    });
    return response.data;
  },

  async blockIP(payload) {
    const response = await apiClient.post('/security/block-ip', payload);
    return response.data;
  },

  async unblockIP(payload) {
    const response = await apiClient.post('/security/unblock-ip', payload);
    return response.data;
  },

  async getWhitelist(params = {}) {
    const response = await apiClient.get('/security/whitelist', {
      params
    });
    return response.data;
  },

  async whitelistIP(payload) {
    const response = await apiClient.post('/security/whitelist', payload);
    return response.data;
  },

  async unwhitelistIP(payload) {
    const response = await apiClient.post('/security/unwhitelist', payload);
    return response.data;
  },

  async getSignatures(params = {}) {
    const response = await apiClient.get('/security/signatures', {
      params
    });
    return response.data;
  },

  async getSignature(hash) {
    const response = await apiClient.get(`/security/signatures/${hash}`);
    return response.data;
  },

  async getAlerts(params = {}) {
    const response = await apiClient.get('/security/alerts', {
      params
    });
    return response.data;
  },

  async getCsrfToken() {
    const response = await apiClient.get('/security/csrf-token');
    return response.data;
  },

  async getModel() {
    const response = await apiClient.get('/security/model');
    return response.data;
  },

  async scoreLog(id) {
    const response = await apiClient.get(`/security/model/score-log/${id}`);
    return response.data;
  },

  async trainModel(payload = {}) {
    const response = await apiClient.post('/security/train-model', payload);
    return response.data;
  },

  async submitFeedback(payload) {
    const response = await apiClient.post('/security/feedback', payload);
    return response.data;
  },

  async sendAlert(payload) {
    const response = await apiClient.post('/security/send-alert', payload);
    return response.data;
  },

  async resetData() {
    const response = await apiClient.post('/security/reset-data');
    return response.data;
  },

  async saveData() {
    const response = await apiClient.post('/security/save');
    return response.data;
  },

  getExportJsonUrl() {
    return `${API_BASE_URL}/security/export/json`;
  },

  getExportCsvUrl() {
    return `${API_BASE_URL}/security/export/csv`;
  }
};

export const simulatorApi = {
  async getScenarios() {
    const response = await apiClient.get('/simulator/scenarios');
    return response.data;
  },

  async getLab() {
    const response = await apiClient.get('/simulator/lab');
    return response.data;
  },

  async runLegacyAttack(payload) {
    const response = await apiClient.post('/simulator/attack', payload, {
      timeout: 120000
    });
    return normalizeSimulatorResponse(response.data);
  },

  async runScenario(payload) {
    const response = await apiClient.post('/simulator/run', payload, {
      timeout: 120000
    });
    return normalizeSimulatorResponse(response.data);
  },

  async runAll(payload = {}) {
    const response = await apiClient.post('/simulator/run-all', payload, {
      timeout: 120000
    });
    return normalizeSimulatorResponse(response.data);
  }
};

export const policyApi = {
  async getPolicy() {
    const response = await apiClient.get('/policy');
    return response.data;
  },

  async getSummary() {
    const response = await apiClient.get('/policy/summary');
    return response.data;
  },

  async updatePolicy(payload) {
    const response = await apiClient.put('/policy', payload);
    return response.data;
  },

  async savePolicy(payload) {
    const response = await apiClient.put('/policy', payload);
    return response.data;
  },

  async resetPolicy() {
    const response = await apiClient.post('/policy/reset');
    return response.data;
  }
};

export const workflowApi = {
  async getStats() {
    const response = await apiClient.get('/workflow/stats');
    return response.data;
  },

  async getWorkflow(id) {
    const response = await apiClient.get(`/workflow/${id}`);
    return response.data;
  },

  async updateWorkflow(id, payload) {
    const response = await apiClient.put(`/workflow/${id}`, payload);
    return response.data;
  },

  async updateIncident(id, payload) {
    const response = await apiClient.put(`/workflow/${id}`, payload);
    return response.data;
  }
};

export const alertWorkflowApi = {
  async getStats() {
    const response = await apiClient.get('/alert-workflow/stats');
    return response.data;
  },

  async getAlert(id) {
    const response = await apiClient.get(`/alert-workflow/${id}`);
    return response.data;
  },

  async updateAlert(id, payload) {
    const response = await apiClient.put(`/alert-workflow/${id}`, payload);
    return response.data;
  }
};

export const auditApi = {
  async getAuditTrail(params = {}) {
    const response = await apiClient.get('/audit', {
      params
    });
    return response.data;
  },

  async getAudit(params = {}) {
    const response = await apiClient.get('/audit', {
      params
    });
    return response.data;
  }
};

export const usersApi = {
  async getUsers() {
    const response = await apiClient.get('/users');
    return response.data;
  },

  async listUsers() {
    const response = await apiClient.get('/users');
    return response.data;
  },

  async createUser(payload) {
    const response = await apiClient.post('/users', payload);
    return response.data;
  },

  async updateUser(id, payload) {
    const response = await apiClient.put(`/users/${id}`, payload);
    return response.data;
  },

  async deleteUser(id) {
    const response = await apiClient.delete(`/users/${id}`);
    return response.data;
  },

  async resetPassword(id, payload) {
    const response = await apiClient.post(`/users/${id}/reset-password`, payload);
    return response.data;
  }
};

export const integrationsApi = {
  async getIntegrations() {
    const response = await apiClient.get('/integrations');
    return response.data;
  },

  async listIntegrations() {
    const response = await apiClient.get('/integrations');
    return response.data;
  },

  async createIntegration(payload) {
    const response = await apiClient.post('/integrations', payload);
    return response.data;
  },

  async updateIntegration(id, payload) {
    const response = await apiClient.put(`/integrations/${id}`, payload);
    return response.data;
  },

  async deleteIntegration(id) {
    const response = await apiClient.delete(`/integrations/${id}`);
    return response.data;
  },

  async rotateKey(id) {
    const response = await apiClient.post(`/integrations/${id}/regenerate-key`);
    return response.data;
  },

  async getSnippet(id) {
    const response = await apiClient.get(`/integrations/${id}/snippet`);
    return response.data;
  }
};

export const diagnosticsApi = {
  async getDiagnostics() {
    const response = await apiClient.get('/diagnostics');
    return response.data;
  },

  async getSummary() {
    const response = await apiClient.get('/diagnostics');
    return response.data;
  }
};

export const siteApi = {
  async getPage() {
    const response = await apiClient.get('/site/page');
    return response.data;
  },

  async getProtectedPage() {
    const response = await apiClient.get('/site/page');
    return response.data;
  },

  async submitComment(payload = {}) {
    const response = await apiClient.post('/site/comment', payload);
    return response.data;
  },

  async login(payload = {}) {
    const response = await apiClient.post('/site/login', payload);
    return response.data;
  },

  async updateProfile(payload = {}, csrfToken = '') {
    const body = {
      name: payload.name || payload.displayName || 'SecureWatch User',
      email: payload.email || 'user@securewatch.local'
    };

    const headers = {};

    if (csrfToken) {
      headers['x-csrf-token'] = csrfToken;
      headers['X-CSRF-Token'] = csrfToken;
    }

    const response = await apiClient.post('/site/update-profile', body, {
      headers
    });

    return response.data;
  },

  async updateProfileWithoutToken(payload = {}) {
    const body = {
      name: payload.name || payload.displayName || 'SecureWatch User',
      email: payload.email || 'user@securewatch.local'
    };

    const response = await apiClient.post('/site/update-profile', body);

    return response.data;
  }
};
const api = {
  API_BASE_URL,
  BACKEND_BASE_URL,
  apiClient,

  security: securityApi,
  securityApi,

  simulator: simulatorApi,
  simulatorApi,

  policy: policyApi,
  policyApi,

  workflow: workflowApi,
  workflowApi,

  alertWorkflow: alertWorkflowApi,
  alertWorkflowApi,

  audit: auditApi,
  auditApi,

  users: usersApi,
  usersApi,

  integrations: integrationsApi,
  integrationsApi,

  diagnostics: diagnosticsApi,
  diagnosticsApi,

  site: siteApi,
  siteApi,

  normalizeListResponse,
  normalizeArrayResponse,
  normalizeStatsResponse,
  normalizeSimulatorResponse,
  formatApiError,
  extractData
};

export default api;



