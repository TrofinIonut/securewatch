const express = require('express');
const jwt = require('jsonwebtoken');

const {
  authenticateUser,
  ensureDefaultAdmin,
  getUser,
  revokeUserSessions
} = require('../services/userStore');
const { requireAuth } = require('../middleware/auth');
const { TOKEN_ISSUER, TOKEN_AUDIENCE } = require('../services/authSession');
const { logSafeError } = require('../security/safeError');

const router = express.Router();

const { getAuthSecret } = require('../config/securityConfig');

const AUTH_SECRET = getAuthSecret(process.env);

const requestedTokenLifetime = Number(process.env.SECUREWATCH_TOKEN_LIFETIME_SECONDS || 8 * 60 * 60);
const TOKEN_LIFETIME_SECONDS = Number.isFinite(requestedTokenLifetime)
  ? Math.min(Math.max(Math.trunc(requestedTokenLifetime), 300), 8 * 60 * 60)
  : 8 * 60 * 60;

function getTokenExpiryDate() {
  return new Date(Date.now() + TOKEN_LIFETIME_SECONDS * 1000);
}

function createToken(user) {
  const expiresAt = getTokenExpiryDate();
  const currentUser = getUser(user.username);

  const token = jwt.sign(
    {
      username: user.username,
      name: user.name,
      role: user.role,
      tokenVersion: Number(currentUser?.tokenVersion || 1)
    },
    AUTH_SECRET,
    {
      algorithm: 'HS256',
      expiresIn: TOKEN_LIFETIME_SECONDS,
      issuer: TOKEN_ISSUER,
      audience: TOKEN_AUDIENCE
    }
  );

  return {
    token,
    expiresAt: expiresAt.toISOString()
  };
}

router.post('/login', async (req, res) => {
  try {
    ensureDefaultAdmin();

    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({
        success: false,
        error: 'Missing credentials',
        message: 'Username and password are required.',
        requestId: req.id || null
      });
    }

    const user = authenticateUser(username, password);

    if (!user) {
      return res.status(401).json({
        success: false,
        error: 'Invalid credentials',
        message: 'Invalid username or password.',
        requestId: req.id || null
      });
    }

    const auth = createToken(user);

    return res.json({
      success: true,
      token: auth.token,
      expiresAt: auth.expiresAt,
      user
    });
  } catch (error) {
    logSafeError('Login failed', error, req.id);

    const production = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
    return res.status(500).json({
      success: false,
      error: 'Login failed',
      message: 'Authentication service unavailable.',
      requestId: req.id || null
    });
  }
});

router.get('/me', requireAuth, (req, res) => {
  return res.json({
    success: true,
    user: req.user
  });
});

router.post('/logout', requireAuth, (req, res) => {
  revokeUserSessions(req.user.username);
  const io = req.app?.locals?.io;
  if (io) {
    io.in(`user:${req.user.username}`).disconnectSockets(true);
  }

  return res.json({
    success: true,
    message: 'Logged out successfully.'
  });
});

module.exports = router;