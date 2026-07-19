const jwt = require('jsonwebtoken');

const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

const AUTH_SECRET =
  process.env.SECUREWATCH_AUTH_SECRET ||
  'securewatch-development-secret-change-this';

function normalizeRole(role) {
  const normalized = String(role || 'viewer').toLowerCase();

  if (ROLE_LEVELS[normalized]) {
    return normalized;
  }

  return 'viewer';
}

function getBearerToken(req) {
  const authorizationHeader = req.headers.authorization || req.headers.Authorization || '';

  if (!authorizationHeader || typeof authorizationHeader !== 'string') {
    return null;
  }

  if (!authorizationHeader.startsWith('Bearer ')) {
    return null;
  }

  return authorizationHeader.slice('Bearer '.length).trim();
}

function getRoleLevel(role) {
  return ROLE_LEVELS[normalizeRole(role)] || ROLE_LEVELS.viewer;
}

function attachUserFromToken(req, decoded) {
  req.user = {
    username: decoded.username,
    name: decoded.name || decoded.username,
    role: normalizeRole(decoded.role)
  };

  req.authUser = req.user;
  req.userRole = req.user.role;
}

function requireAuth(req, res, next) {
  const token = getBearerToken(req);

  if (!token) {
    return res.status(401).json({
      success: false,
      error: 'Authentication required',
      message: 'Authentication required.',
      requestId: req.id || null
    });
  }

  try {
    const decoded = jwt.verify(token, AUTH_SECRET);

    if (!decoded || !decoded.username) {
      return res.status(401).json({
        success: false,
        error: 'Invalid token',
        message: 'Your session is invalid. Please log in again.',
        requestId: req.id || null
      });
    }

    attachUserFromToken(req, decoded);

    return next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      error: 'Invalid token',
      message: 'Your session is invalid or expired. Please log in again.',
      requestId: req.id || null
    });
  }
}

function requireRole(requiredRole) {
  return function requireRoleMiddleware(req, res, next) {
    const userRole = normalizeRole(req.user?.role || req.authUser?.role || req.userRole);
    const userLevel = getRoleLevel(userRole);
    const requiredLevel = getRoleLevel(requiredRole);

    if (userLevel < requiredLevel) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: `This action requires ${requiredRole} permissions.`,
        requiredRole,
        currentRole: userRole,
        requestId: req.id || null
      });
    }

    return next();
  };
}

function optionalAuth(req, res, next) {
  const token = getBearerToken(req);

  if (!token) {
    return next();
  }

  try {
    const decoded = jwt.verify(token, AUTH_SECRET);

    if (decoded?.username) {
      attachUserFromToken(req, decoded);
    }
  } catch (error) {
    // Optional auth should not block the request.
  }

  return next();
}

module.exports = {
  ROLE_LEVELS,
  normalizeRole,
  getBearerToken,
  requireAuth,
  requireRole,
  optionalAuth
};