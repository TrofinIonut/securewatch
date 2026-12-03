'use strict';

const jwt = require('jsonwebtoken');
const { getAuthSecret } = require('../config/securityConfig');
const { getUser } = require('./userStore');
const { isSessionCurrent } = require('../security/sessionGuard');

const AUTH_SECRET = getAuthSecret(process.env);
const TOKEN_ISSUER = 'securewatch';
const TOKEN_AUDIENCE = 'securewatch-dashboard';

function normalizeRole(role) {
  const normalized = String(role || 'viewer').trim().toLowerCase();
  return ['admin', 'analyst', 'viewer'].includes(normalized) ? normalized : 'viewer';
}

function verifySessionToken(token) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 8192) {
    return null;
  }

  try {
    const decoded = jwt.verify(token, AUTH_SECRET, {
      algorithms: ['HS256'],
      issuer: TOKEN_ISSUER,
      audience: TOKEN_AUDIENCE
    });

    if (!decoded || typeof decoded.username !== 'string') {
      return null;
    }

    const currentUser = getUser(decoded.username);

    if (!isSessionCurrent(decoded, currentUser)) {
      return null;
    }

    return {
      username: currentUser.username,
      name: currentUser.name || currentUser.username,
      role: normalizeRole(currentUser.role)
    };
  } catch (error) {
    return null;
  }
}

module.exports = {
  TOKEN_ISSUER,
  TOKEN_AUDIENCE,
  verifySessionToken
};
