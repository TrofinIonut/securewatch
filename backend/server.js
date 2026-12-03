require('dotenv').config();

const {
  shouldEnableTestRoutes,
  getInspectionFailureMode,
  validateProductionConfig
} = require('./config/securityConfig');

validateProductionConfig(process.env);

const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const { v4: uuidv4 } = require('uuid');
const { Server } = require('socket.io');

const connectDB = require('./config/db');

const { checkBlockedIP, loadBlockedIPs } = require('./middleware/ipBlocker');
const rateLimiter = require('./middleware/rateLimiter');
const csrfProtection = require('./middleware/csrfProtection');
const securityMonitor = require('./middleware/securityMonitor');
const attachSecurityPolicy = require('./middleware/securityPolicy');
const { requireSecurityPermission } = require('./middleware/securityPermissions');

const authRoutes = require('./routes/auth');
const policyRoutes = require('./routes/policy');
const incidentWorkflowRoutes = require('./routes/incidentWorkflow');
const alertWorkflowRoutes = require('./routes/alertWorkflow');
const auditRoutes = require('./routes/audit');
const usersRoutes = require('./routes/users');
const diagnosticsRoutes = require('./routes/diagnostics');
const integrationsRoutes = require('./routes/integrations');
const collectorRoutes = require('./routes/collector');
const securityRoutes = require('./routes/security');
const simulatorRoutes = require('./routes/simulator');
const testRoutes = require('./routes/test');
const siteRoutes = require('./routes/site');

const { requireAuth, requireRole } = require('./middleware/auth');
const { verifySessionToken } = require('./services/authSession');
const { canAccessRealtimeEvents } = require('./security/sessionGuard');
const { requestSizePreflight, requestSizeGuard, getRequestLimits } = require('./middleware/requestSizeGuard');
const { startRetentionCleanup } = require('./services/retentionService');
const { redactUrl } = require('./security/redaction');
const { logSafeError, getSafeHttpError } = require('./security/safeError');
const { parseTrustProxySetting } = require('./security/proxyTrust');

const app = express();

const PORT = Number(process.env.PORT || 5000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const FRONTEND_ORIGIN = NODE_ENV === 'production'
  ? process.env.FRONTEND_ORIGIN_PRODUCTION || process.env.FRONTEND_ORIGIN || `http://localhost:${PORT}`
  : process.env.FRONTEND_ORIGIN || 'http://localhost:3000';
const FRONTEND_BUILD_DIR = path.join(__dirname, '..', 'frontend', 'build');
const FRONTEND_INDEX_FILE = path.join(FRONTEND_BUILD_DIR, 'index.html');
const TEST_ROUTES_ENABLED = shouldEnableTestRoutes(process.env);

function frontendBuildAvailable() {
  return fs.existsSync(FRONTEND_INDEX_FILE);
}


app.disable('x-powered-by');
app.set('trust proxy', parseTrustProxySetting(process.env.TRUST_PROXY));

function requestContext(req, res, next) {
  const suppliedRequestId = req.get('X-Request-ID') || '';
  req.id = /^[A-Za-z0-9._:-]{1,128}$/.test(suppliedRequestId)
    ? suppliedRequestId
    : uuidv4();
  req.startTime = Date.now();

  res.setHeader('X-Request-ID', req.id);

  const originalWriteHead = res.writeHead;

  res.writeHead = function writeHeadWithTiming(...args) {
    if (!res.headersSent) {
      const duration = Date.now() - req.startTime;
      res.setHeader('X-Response-Time', `${duration}ms`);
    }

    return originalWriteHead.apply(this, args);
  };

  res.on('finish', () => {
    const duration = Date.now() - req.startTime;

    console.log(
      `${req.method} ${redactUrl(req.originalUrl)} ${res.statusCode} ${duration}ms requestId=${req.id}`
    );
  });

  next();
}

app.use(requestContext);

app.use(helmet({
  contentSecurityPolicy: NODE_ENV === 'production'
    ? {
        useDefaults: true,
        directives: {
          "default-src": ["'self'"],
          "base-uri": ["'self'"],
          "font-src": ["'self'", 'https:', 'data:'],
          "form-action": ["'self'"],
          "frame-ancestors": ["'none'"],
          "img-src": ["'self'", 'data:', 'https:'],
          "object-src": ["'none'"],
          "script-src": ["'self'"],
          "style-src": ["'self'", "'unsafe-inline'"],
          "connect-src": ["'self'", FRONTEND_ORIGIN, 'ws:', 'wss:']
        }
      }
    : false,
  crossOriginEmbedderPolicy: false,
  referrerPolicy: {
    policy: 'no-referrer'
  },
  noSniff: true,
  frameguard: {
    action: 'deny'
  }
}));

app.use(cors({
  origin: FRONTEND_ORIGIN,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Request-ID',
    'X-CSRF-Token',
    'X-XSRF-Token',
    'X-SecureWatch-API-Key',
    'X-API-Key'
  ],
  exposedHeaders: [
    'X-Request-ID',
    'X-Response-Time',
    'X-SecureWatch-Detected'
  ]
}));

// Reject obviously oversized requests before parsing them into memory.
app.use(requestSizePreflight);

const maxRequestBodyBytes = getRequestLimits(process.env).maxBodyBytes;

// Parsers and the later post-parse guard share one hard ceiling so chunked
// requests cannot force the parsers to buffer a much larger body first.
app.use(express.json({ limit: maxRequestBodyBytes }));

app.use(express.urlencoded({
  extended: true,
  limit: maxRequestBodyBytes
}));

app.use(express.text({
  type: ['application/xml', 'text/xml', 'text/plain'],
  limit: maxRequestBodyBytes
}));

// Also measure parsed bodies so chunked requests without Content-Length are
// subject to the same inspection budget.
app.use(requestSizeGuard);

app.use(checkBlockedIP);

app.use(rateLimiter);

app.use('/api/auth/login', rateLimiter.strictLimiter);
app.use('/api/site/login', rateLimiter.strictLimiter);
if (TEST_ROUTES_ENABLED) {
  app.use('/api/test/login', rateLimiter.strictLimiter);
}
app.use('/api/security/block-ip', rateLimiter.strictLimiter);
app.use('/api/security/unblock-ip', rateLimiter.strictLimiter);
app.use('/api/security/whitelist', rateLimiter.strictLimiter);
app.use('/api/security/unwhitelist', rateLimiter.strictLimiter);

app.use('/api/auth', authRoutes);
app.use('/api/collector', collectorRoutes);

app.use('/api/policy', requireAuth, requireRole('admin'), policyRoutes);
app.use('/api/users', requireAuth, requireRole('admin'), usersRoutes);
app.use('/api/diagnostics', requireAuth, requireRole('admin'), diagnosticsRoutes);
app.use('/api/integrations', requireAuth, requireRole('admin'), integrationsRoutes);
app.use('/api/workflow', requireAuth, requireRole('analyst'), incidentWorkflowRoutes);
app.use('/api/alert-workflow', requireAuth, requireRole('analyst'), alertWorkflowRoutes);
app.use('/api/audit', requireAuth, requireRole('admin'), auditRoutes);

app.use(csrfProtection.verifyCsrfToken);

app.use(attachSecurityPolicy);

app.use(securityMonitor);

const HONEYPOT_PATHS = [
  '/admin/config.bak',
  '/admin/.env',
  '/phpmyadmin',
  '/wp-admin/setup-config.php',
  '/api/legacy/exec',
  '/debug/console',
  '/.git/config',
  '/server-status'
];

function handleHoneypotTrap(req, res) {
  const requestId = req.id || null;
  const trapPath = redactUrl(req.originalUrl || req.path || '');

  res.setHeader('X-SecureWatch-Detected', 'true');
  res.setHeader('X-SecureWatch-Detection-Type', 'Honeypot Access');

  console.warn(
    'Honeypot trap accessed: ' + req.method + ' ' + trapPath + ' requestId=' + (requestId || 'unknown')
  );

  return res.status(404).json({
    error: 'Not found',
    requestId
  });
}

HONEYPOT_PATHS.forEach(honeypotPath => {
  app.all(honeypotPath, handleHoneypotTrap);
});

app.get('/health', (req, res) => {
  res.json({
    status: 'OK',
    app: 'SecureWatch',
    environment: NODE_ENV,
    frontendBuildServed: NODE_ENV === 'production' && frontendBuildAvailable(),
    timestamp: new Date().toISOString(),
    requestId: req.id
  });
});

app.use('/api/security', requireAuth, requireSecurityPermission, securityRoutes);
app.use('/api/simulator', requireAuth, requireRole('analyst'), simulatorRoutes);

if (TEST_ROUTES_ENABLED) {
  app.use('/api/test', testRoutes);
  app.use('/api/site', siteRoutes);
}

if (NODE_ENV === 'production' && frontendBuildAvailable()) {
  app.use(express.static(FRONTEND_BUILD_DIR, {
    index: false,
    maxAge: '1d',
    setHeaders: (res, filePath) => {
      if (filePath.endsWith('index.html')) {
        res.setHeader('Cache-Control', 'no-store');
      }
    }
  }));

  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/') || req.path === '/health') {
      return next();
    }

    return res.sendFile(FRONTEND_INDEX_FILE);
  });
}

app.use((req, res) => {
  res.status(404).json({
    error: 'Not found',
    message: 'The requested endpoint does not exist.',
    requestId: req.id
  });
});

app.use((err, req, res, next) => {
  const safeError = getSafeHttpError(err);
  logSafeError('Unhandled HTTP request error', err, req.id);

  return res.status(safeError.status).json({
    error: safeError.error,
    message: safeError.message,
    requestId: req.id || null
  });
});

async function bootstrap() {
  try {
    await connectDB();
    await loadBlockedIPs();
    startRetentionCleanup();

    const server = http.createServer(app);

    const io = new Server(server, {
      cors: {
        origin: FRONTEND_ORIGIN,
        credentials: true
      }
    });

    app.locals.io = io;

    // Security event payloads contain incident metadata and evidence. Only
    // authenticated analysts and administrators may subscribe to this feed.
    io.use((socket, next) => {
      const authToken = socket.handshake.auth?.token;
      const authorization = socket.handshake.headers?.authorization || '';
      const bearerToken = /^Bearer\s+/i.test(authorization)
        ? authorization.replace(/^Bearer\s+/i, '').trim()
        : null;
      const user = verifySessionToken(authToken || bearerToken);

      if (!canAccessRealtimeEvents(user)) {
        return next(new Error('Unauthorized'));
      }

      socket.data.user = user;
      return next();
    });

    io.on('connection', (socket) => {
      const username = socket.data.user.username;
      socket.join(`user:${username}`);
      console.log(`Authenticated dashboard client connected username=${username} socketId=${socket.id}`);

      socket.emit('system-status', {
        status: 'connected',
        message: 'SecureWatch real-time monitoring connected',
        timestamp: new Date().toISOString()
      });

      socket.on('disconnect', () => {
        console.log(`Dashboard client disconnected username=${username} socketId=${socket.id}`);
      });
    });

    server.on('error', (error) => {
      if (error.code === 'EADDRINUSE') {
        console.error(`Port ${PORT} is already in use. Stop the old backend process or change PORT in backend/.env.`);
        process.exit(1);
      }

      logSafeError('HTTP server error', error);
      process.exit(1);
    });

    server.listen(PORT, () => {
      console.log('============================================================');
      console.log('SecureWatch backend started');
      console.log(`Port: ${PORT}`);
      console.log(`Environment: ${NODE_ENV}`);
      console.log(`Frontend origin: ${FRONTEND_ORIGIN}`);
      console.log(`Trust proxy: ${JSON.stringify(app.get('trust proxy'))}`);
      console.log(`Production frontend build: ${frontendBuildAvailable() ? 'available' : 'not found'}`);
      console.log(`Serving frontend build: ${NODE_ENV === 'production' && frontendBuildAvailable() ? 'yes' : 'no'}`);
      console.log('Authentication: enabled (current-account and session-version checked per request)');
      console.log('Socket.IO: authenticated analyst/admin sessions only');
      console.log(`Request inspection failure mode: ${getInspectionFailureMode(process.env)}`);
      console.log('Request inspection limits: ' + JSON.stringify(getRequestLimits(process.env)));
      console.log('User management: enabled');
      console.log('Role permissions: enabled');
      console.log('Security API permissions: enabled');
      console.log('Security policy: admin only');
      console.log('Website integrations: enabled');
      console.log('Collector endpoint: /api/collector/inspect');
      console.log('Audit trail: admin only');
      console.log('Diagnostics: admin only');
      console.log('Incident workflow: analyst/admin');
      console.log('Alert workflow: analyst/admin');
      console.log('Protected routes: /api/users, /api/policy, /api/integrations, /api/diagnostics, /api/workflow, /api/alert-workflow, /api/audit, /api/security, /api/simulator');

      console.log(`Test-only routes: ${TEST_ROUTES_ENABLED ? 'enabled (development only)' : 'disabled'}`);
      console.log(`Demo protected-site routes: ${TEST_ROUTES_ENABLED ? 'enabled (development only)' : 'disabled'}`);

      if (NODE_ENV === 'production' && !frontendBuildAvailable()) {
        console.log('WARNING: frontend build not found. Run npm run build before npm run start:prod.');
      }

      console.log('============================================================');
    });

    function shutdown(signal) {
      console.log(`${signal} received. Shutting down SecureWatch...`);

      io.close(() => {
        server.close(() => {
          console.log('SecureWatch backend stopped.');
          process.exit(0);
        });
      });

      setTimeout(() => {
        console.error('Forced shutdown because graceful shutdown timed out.');
        process.exit(1);
      }, 10000).unref();
    }

    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
  } catch (error) {
    logSafeError('Failed to start SecureWatch backend', error);
    process.exit(1);
  }
}

if (require.main === module) {
  bootstrap();
}

module.exports = app;

