const fs = require('fs');
const path = require('path');
const os = require('os');
const express = require('express');

const router = express.Router();

const BACKEND_ROOT = path.join(__dirname, '..');

const STORAGE_FILES = [
  {
    key: 'mainData',
    label: 'Main Security Data',
    filename: 'securewatch-data.json'
  },
  {
    key: 'policy',
    label: 'Security Policy',
    filename: 'security-policy.json'
  },
  {
    key: 'incidentWorkflow',
    label: 'Incident Workflow',
    filename: 'incident-workflow.json'
  },
  {
    key: 'alertWorkflow',
    label: 'Alert Workflow',
    filename: 'alert-workflow.json'
  },
  {
    key: 'auditTrail',
    label: 'Audit Trail',
    filename: 'audit-log.json'
  },
  {
    key: 'users',
    label: 'User Store',
    filename: 'securewatch-users.json'
  },
  {
    key: 'package',
    label: 'Backend Package',
    filename: 'package.json'
  }
];

function formatBytes(bytes) {
  const value = Number(bytes || 0);

  if (value < 1024) {
    return `${value} B`;
  }

  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }

  if (value < 1024 * 1024 * 1024) {
    return `${(value / 1024 / 1024).toFixed(1)} MB`;
  }

  return `${(value / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

function safeReadJson(filePath) {
  try {
    if (!fs.existsSync(filePath)) {
      return {
        ok: false,
        reason: 'missing',
        value: null
      };
    }

    const raw = fs.readFileSync(filePath, 'utf8');

    return {
      ok: true,
      reason: 'valid_json',
      value: JSON.parse(raw)
    };
  } catch (error) {
    return {
      ok: false,
      reason: error.message,
      value: null
    };
  }
}

function inspectFile(file) {
  const filePath = path.join(BACKEND_ROOT, file.filename);

  try {
    const exists = fs.existsSync(filePath);

    if (!exists) {
      return {
        key: file.key,
        label: file.label,
        filename: file.filename,
        exists: false,
        readable: false,
        validJson: false,
        sizeBytes: 0,
        sizeFormatted: '0 B',
        modifiedAt: null,
        summary: 'File has not been created yet.'
      };
    }

    const stat = fs.statSync(filePath);
    const jsonResult = safeReadJson(filePath);

    let summary = 'File exists.';

    if (jsonResult.ok && jsonResult.value && typeof jsonResult.value === 'object') {
      const value = jsonResult.value;

      if (Array.isArray(value)) {
        summary = `${value.length} array item(s).`;
      } else {
        const keys = Object.keys(value);
        summary = `${keys.length} top-level field(s): ${keys.slice(0, 5).join(', ')}${keys.length > 5 ? '...' : ''}`;
      }
    } else if (!jsonResult.ok) {
      summary = `File exists but JSON check failed: ${jsonResult.reason}`;
    }

    return {
      key: file.key,
      label: file.label,
      filename: file.filename,
      exists: true,
      readable: true,
      validJson: jsonResult.ok,
      jsonReason: jsonResult.reason,
      sizeBytes: stat.size,
      sizeFormatted: formatBytes(stat.size),
      modifiedAt: stat.mtime.toISOString(),
      summary
    };
  } catch (error) {
    return {
      key: file.key,
      label: file.label,
      filename: file.filename,
      exists: false,
      readable: false,
      validJson: false,
      sizeBytes: 0,
      sizeFormatted: '0 B',
      modifiedAt: null,
      summary: error.message
    };
  }
}

function getPackageInfo() {
  const packagePath = path.join(BACKEND_ROOT, 'package.json');
  const result = safeReadJson(packagePath);

  if (!result.ok || !result.value) {
    return {
      name: 'SecureWatch Backend',
      version: 'unknown',
      scripts: {},
      dependencies: {}
    };
  }

  return {
    name: result.value.name || 'SecureWatch Backend',
    version: result.value.version || 'unknown',
    scripts: result.value.scripts || {},
    dependencies: result.value.dependencies || {}
  };
}

function getRuntimeInfo(req) {
  const memory = process.memoryUsage();

  return {
    app: 'SecureWatch',
    nodeVersion: process.version,
    platform: process.platform,
    architecture: process.arch,
    pid: process.pid,
    uptimeSeconds: Math.round(process.uptime()),
    uptimeFormatted: `${Math.floor(process.uptime() / 3600)}h ${Math.floor((process.uptime() % 3600) / 60)}m ${Math.floor(process.uptime() % 60)}s`,
    environment: process.env.NODE_ENV || 'development',
    port: Number(process.env.PORT || 5000),
    frontendOrigin: process.env.FRONTEND_ORIGIN || 'http://localhost:3000',
    trustProxy: req.app.get('trust proxy'),
    authDisabled: process.env.SECUREWATCH_AUTH_DISABLED === 'true',
    memory: {
      rss: memory.rss,
      rssFormatted: formatBytes(memory.rss),
      heapTotal: memory.heapTotal,
      heapTotalFormatted: formatBytes(memory.heapTotal),
      heapUsed: memory.heapUsed,
      heapUsedFormatted: formatBytes(memory.heapUsed),
      external: memory.external,
      externalFormatted: formatBytes(memory.external)
    },
    host: {
      hostname: os.hostname(),
      type: os.type(),
      release: os.release(),
      cpus: os.cpus().length,
      totalMemory: os.totalmem(),
      totalMemoryFormatted: formatBytes(os.totalmem()),
      freeMemory: os.freemem(),
      freeMemoryFormatted: formatBytes(os.freemem())
    }
  };
}

function getSecurityModules() {
  return [
    {
      key: 'authentication',
      label: 'Authentication',
      status: process.env.SECUREWATCH_AUTH_DISABLED === 'true' ? 'disabled' : 'enabled',
      description: 'Bearer-token authentication for SecureWatch console routes.'
    },
    {
      key: 'roles',
      label: 'Role Permissions',
      status: 'enabled',
      description: 'Admin, analyst, and viewer role levels are enforced on protected routes.'
    },
    {
      key: 'rateLimiter',
      label: 'Rate Limiter',
      status: 'enabled',
      description: 'Request rate limiting middleware is mounted before security routes.'
    },
    {
      key: 'csrf',
      label: 'CSRF Protection',
      status: 'enabled',
      description: 'CSRF middleware protects configured state-changing test/site routes.'
    },
    {
      key: 'securityMonitor',
      label: 'Security Monitor',
      status: 'enabled',
      description: 'Request inspection pipeline is mounted for monitored traffic.'
    },
    {
      key: 'policy',
      label: 'Security Policy',
      status: 'enabled',
      description: 'Active policy is attached to inspected requests.'
    },
    {
      key: 'incidentWorkflow',
      label: 'Incident Workflow',
      status: 'enabled',
      description: 'Incident statuses and analyst notes are persisted.'
    },
    {
      key: 'alertWorkflow',
      label: 'Alert Workflow',
      status: 'enabled',
      description: 'Alert statuses and alert notes are persisted.'
    },
    {
      key: 'auditTrail',
      label: 'Audit Trail',
      status: 'enabled',
      description: 'Administrative and analyst actions are recorded.'
    },
    {
      key: 'socket',
      label: 'Socket.IO Live Feed',
      status: 'enabled',
      description: 'Real-time dashboard events are emitted through Socket.IO.'
    }
  ];
}

function buildDiagnostics(req) {
  const files = STORAGE_FILES.map(inspectFile);
  const packageInfo = getPackageInfo();

  const missingRequiredFiles = files.filter(file => !file.exists && file.key !== 'package');
  const invalidJsonFiles = files.filter(file => file.exists && !file.validJson);

  let overallStatus = 'healthy';

  if (invalidJsonFiles.length > 0) {
    overallStatus = 'degraded';
  }

  if (missingRequiredFiles.length > 3) {
    overallStatus = 'initializing';
  }

  return {
    success: true,
    generatedAt: new Date().toISOString(),
    requestId: req.id || null,
    overallStatus,
    runtime: getRuntimeInfo(req),
    package: packageInfo,
    storage: {
      backendRoot: BACKEND_ROOT,
      files,
      missingRequiredFiles: missingRequiredFiles.length,
      invalidJsonFiles: invalidJsonFiles.length,
      totalSizeBytes: files.reduce((sum, file) => sum + Number(file.sizeBytes || 0), 0),
      totalSizeFormatted: formatBytes(files.reduce((sum, file) => sum + Number(file.sizeBytes || 0), 0))
    },
    modules: getSecurityModules()
  };
}

router.get('/', (req, res) => {
  res.json(buildDiagnostics(req));
});

router.get('/storage', (req, res) => {
  const files = STORAGE_FILES.map(inspectFile);

  res.json({
    success: true,
    files,
    totalSizeBytes: files.reduce((sum, file) => sum + Number(file.sizeBytes || 0), 0),
    totalSizeFormatted: formatBytes(files.reduce((sum, file) => sum + Number(file.sizeBytes || 0), 0))
  });
});

router.get('/runtime', (req, res) => {
  res.json({
    success: true,
    runtime: getRuntimeInfo(req)
  });
});

router.get('/modules', (req, res) => {
  res.json({
    success: true,
    modules: getSecurityModules()
  });
});

module.exports = router;