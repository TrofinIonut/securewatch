export const ROLES = {
  VIEWER: 'viewer',
  ANALYST: 'analyst',
  ADMIN: 'admin'
};

export const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

export const PAGE_PERMISSIONS = {
  dashboard: ROLES.VIEWER,
  liveMonitor: ROLES.VIEWER,
  incidents: ROLES.VIEWER,
  analytics: ROLES.VIEWER,
  blockedIps: ROLES.VIEWER,
  trustedIps: ROLES.VIEWER,
  signatures: ROLES.VIEWER,
  csrf: ROLES.VIEWER,

  simulator: ROLES.ANALYST,
  alerts: ROLES.ANALYST,

  securityPolicy: ROLES.ADMIN,
  users: ROLES.ADMIN,
  integrations: ROLES.ADMIN,
  auditTrail: ROLES.ADMIN,
  diagnostics: ROLES.ADMIN
};

export const ACTION_PERMISSIONS = {
  viewDashboard: ROLES.VIEWER,
  viewLogs: ROLES.VIEWER,
  viewStats: ROLES.VIEWER,
  viewBlockedIps: ROLES.VIEWER,
  viewWhitelist: ROLES.VIEWER,
  exportData: ROLES.VIEWER,

  updateIncidentWorkflow: ROLES.ANALYST,
  updateAlertWorkflow: ROLES.ANALYST,
  runSimulator: ROLES.ANALYST,
  submitFeedback: ROLES.ANALYST,
  blockIp: ROLES.ANALYST,
  unblockIp: ROLES.ANALYST,
  sendAlert: ROLES.ANALYST,

  updatePolicy: ROLES.ADMIN,
  manageUsers: ROLES.ADMIN,
  manageIntegrations: ROLES.ADMIN,
  viewAuditTrail: ROLES.ADMIN,
  viewDiagnostics: ROLES.ADMIN,
  whitelistIp: ROLES.ADMIN,
  unwhitelistIp: ROLES.ADMIN,
  trainModel: ROLES.ADMIN,
  resetData: ROLES.ADMIN,
  saveSystemData: ROLES.ADMIN
};

export function normalizeRole(role) {
  const normalized = String(role || '').toLowerCase();

  if (ROLE_LEVELS[normalized]) {
    return normalized;
  }

  return ROLES.VIEWER;
}

export function getRoleLevel(role) {
  return ROLE_LEVELS[normalizeRole(role)] || ROLE_LEVELS.viewer;
}

export function hasRole(userOrRole, requiredRole) {
  const currentRole = typeof userOrRole === 'string'
    ? userOrRole
    : userOrRole?.role;

  const currentLevel = getRoleLevel(currentRole);
  const requiredLevel = getRoleLevel(requiredRole);

  return currentLevel >= requiredLevel;
}

export function isAdmin(userOrRole) {
  return hasRole(userOrRole, ROLES.ADMIN);
}

export function isAnalyst(userOrRole) {
  return hasRole(userOrRole, ROLES.ANALYST);
}

export function isViewer(userOrRole) {
  return hasRole(userOrRole, ROLES.VIEWER);
}

// Real-time incident broadcasts contain sensitive evidence and are restricted
// to the same analyst/admin roles enforced by the backend Socket.IO guard.
export function canAccessRealtimeEvents(userOrRole) {
  return hasRole(userOrRole, ROLES.ANALYST);
}

export function canAccessPage(userOrRole, pageKey) {
  const requiredRole = PAGE_PERMISSIONS[pageKey] || ROLES.VIEWER;

  return hasRole(userOrRole, requiredRole);
}

export function canPerformAction(userOrRole, actionKey) {
  const requiredRole = ACTION_PERMISSIONS[actionKey] || ROLES.ADMIN;

  return hasRole(userOrRole, requiredRole);
}

export function getDeniedMessage(actionLabel, requiredRole) {
  return `${actionLabel || 'This action'} requires ${requiredRole || 'a higher role'} permissions.`;
}

const permissions = {
  ROLES,
  ROLE_LEVELS,
  PAGE_PERMISSIONS,
  ACTION_PERMISSIONS,
  normalizeRole,
  getRoleLevel,
  hasRole,
  isAdmin,
  isAnalyst,
  isViewer,
  canAccessRealtimeEvents,
  canAccessPage,
  canPerformAction,
  getDeniedMessage
};

export default permissions;