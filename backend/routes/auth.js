const express = require('express');
const jwt = require('jsonwebtoken');

const {
  authenticateUser,
  ensureDefaultAdmin
} = require('../services/userStore');

const router = express.Router();

const AUTH_SECRET =
  process.env.SECUREWATCH_AUTH_SECRET ||
  'securewatch-development-secret-change-this';

const TOKEN_LIFETIME_SECONDS = Number(
  process.env.SECUREWATCH_TOKEN_LIFETIME_SECONDS || 8 * 60 * 60
);

function getTokenExpiryDate() {
  return new Date(Date.now() + TOKEN_LIFETIME_SECONDS * 1000);
}

function createToken(user) {
  const expiresAt = getTokenExpiryDate();

  const token = jwt.sign(
    {
      username: user.username,
      name: user.name,
      role: user.role
    },
    AUTH_SECRET,
    {
      expiresIn: TOKEN_LIFETIME_SECONDS
    }
  );

  return {
    token,
    expiresAt: expiresAt.toISOString()
  };
}

function getBearerToken(req) {
  const header = req.headers.authorization || '';

  if (!header.startsWith('Bearer ')) {
    return null;
  }

  return header.slice('Bearer '.length).trim();
}

function verifyToken(req, res, next) {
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

    req.user = {
      username: decoded.username,
      name: decoded.name || decoded.username,
      role: decoded.role || 'viewer'
    };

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
    console.error('Login failed:', error);

    return res.status(500).json({
      success: false,
      error: 'Login failed',
      message: error.message || 'Login failed.',
      requestId: req.id || null
    });
  }
});

router.get('/me', verifyToken, (req, res) => {
  return res.json({
    success: true,
    user: req.user
  });
});

router.post('/logout', verifyToken, (req, res) => {
  return res.json({
    success: true,
    message: 'Logged out successfully.'
  });
});

module.exports = router;