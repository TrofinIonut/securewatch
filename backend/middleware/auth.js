'use strict';

const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

const { verifySessionToken } = require('../services/authSession');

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

function attachCurrentUser(req, user) {
  req.user = user;
  req.authUser = user;
  req.userRole = user.role;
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

  const user = verifySessionToken(token);

  if (!user) {
    return res.status(401).json({
      success: false,
      error: 'Invalid token',
      message: 'Your session is invalid, revoked, or expired. Please log in again.',
      requestId: req.id || null
    });
  }

  attachCurrentUser(req, user);
  return next();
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

  if (token) {
    const user = verifySessionToken(token);
    if (user) {
      attachCurrentUser(req, user);
    }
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
