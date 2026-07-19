const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

function getUserRole(req) {
  const role =
    req.user?.role ||
    req.authUser?.role ||
    req.auth?.role ||
    req.userRole ||
    'viewer';

  return String(role).toLowerCase();
}

function hasRole(req, requiredRole) {
  const userRole = getUserRole(req);
  const userLevel = ROLE_LEVELS[userRole] || ROLE_LEVELS.viewer;
  const requiredLevel = ROLE_LEVELS[requiredRole] || ROLE_LEVELS.viewer;

  return userLevel >= requiredLevel;
}

function normalizePath(pathValue) {
  if (!pathValue) {
    return '/';
  }

  let normalized = String(pathValue).toLowerCase();

  if (!normalized.startsWith('/')) {
    normalized = `/${normalized}`;
  }

  normalized = normalized.replace(/\/+/g, '/');

  if (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }

  return normalized;
}

function isReadOnlyRequest(req) {
  return ['GET', 'HEAD', 'OPTIONS'].includes(req.method);
}

function getRequiredRoleForSecurityAction(req) {
  const requestPath = normalizePath(req.path);

  if (isReadOnlyRequest(req)) {
    return 'viewer';
  }

  const analystActions = [
    /^\/feedback$/,
    /^\/block-ip$/,
    /^\/unblock-ip$/,
    /^\/send-alert$/
  ];

  const adminActions = [
    /^\/train-model$/,
    /^\/whitelist$/,
    /^\/unwhitelist$/,
    /^\/reset-data$/,
    /^\/save$/
  ];

  if (adminActions.some(pattern => pattern.test(requestPath))) {
    return 'admin';
  }

  if (analystActions.some(pattern => pattern.test(requestPath))) {
    return 'analyst';
  }

  return 'admin';
}

function requireSecurityPermission(req, res, next) {
  const requiredRole = getRequiredRoleForSecurityAction(req);
  const userRole = getUserRole(req);

  if (hasRole(req, requiredRole)) {
    return next();
  }

  return res.status(403).json({
    success: false,
    error: 'Forbidden',
    message: 'Your account role does not allow this security action.',
    requiredRole,
    currentRole: userRole,
    requestId: req.id || null
  });
}

module.exports = {
  ROLE_LEVELS,
  getUserRole,
  hasRole,
  getRequiredRoleForSecurityAction,
  requireSecurityPermission
};