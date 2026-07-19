const http = require('http');
const https = require('https');

function requestJson(url, payload, headers = {}, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const transport = parsedUrl.protocol === 'https:' ? https : http;
    const body = JSON.stringify(payload);

    const request = transport.request({
      method: 'POST',
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        ...headers
      },
      timeout: timeoutMs
    }, (response) => {
      let raw = '';

      response.on('data', chunk => {
        raw += chunk;
      });

      response.on('end', () => {
        try {
          resolve({
            statusCode: response.statusCode,
            data: raw ? JSON.parse(raw) : {}
          });
        } catch (error) {
          resolve({
            statusCode: response.statusCode,
            data: {}
          });
        }
      });
    });

    request.on('timeout', () => {
      request.destroy(new Error('SecureWatch collector request timed out.'));
    });

    request.on('error', reject);

    request.write(body);
    request.end();
  });
}

function getClientIp(req) {
  return (
    req.headers['x-forwarded-for'] ||
    req.headers['x-real-ip'] ||
    req.socket?.remoteAddress ||
    req.ip ||
    'unknown'
  ).split(',')[0].trim();
}

function sanitizeHeaders(headers = {}) {
  const blocked = new Set([
    'authorization',
    'cookie',
    'set-cookie',
    'x-securewatch-api-key'
  ]);

  const clean = {};

  Object.entries(headers).forEach(([key, value]) => {
    if (!blocked.has(String(key).toLowerCase())) {
      clean[key] = value;
    }
  });

  return clean;
}

function buildSnapshot(req) {
  return {
    requestId: req.id || req.headers['x-request-id'] || null,
    method: req.method,
    path: req.path || req.url,
    url: req.originalUrl || req.url,
    originalUrl: req.originalUrl || req.url,
    ip: getClientIp(req),
    headers: sanitizeHeaders(req.headers || {}),
    query: req.query || {},
    body: req.body || {},
    params: req.params || {},
    timestamp: new Date().toISOString()
  };
}

function securewatchMiddleware(options = {}) {
  const collectorUrl = options.collectorUrl || process.env.SECUREWATCH_COLLECTOR_URL;
  const apiKey = options.apiKey || process.env.SECUREWATCH_API_KEY;
  const timeoutMs = Number(options.timeoutMs || process.env.SECUREWATCH_TIMEOUT_MS || 2500);
  const failOpen = options.failOpen !== false;

  if (!collectorUrl) {
    throw new Error('SecureWatch collectorUrl is required.');
  }

  if (!apiKey) {
    throw new Error('SecureWatch apiKey is required.');
  }

  return async function securewatchExpressMiddleware(req, res, next) {
    try {
      const snapshot = buildSnapshot(req);

      const response = await requestJson(
        collectorUrl,
        snapshot,
        {
          'x-securewatch-api-key': apiKey
        },
        timeoutMs
      );

      const decision = response.data?.decision || {};

      req.securewatch = {
        decision,
        response: response.data
      };

      if (decision.shouldBlock || decision.shouldBlockRequest || decision.shouldBlockIP) {
        return res.status(decision.statusCode || 403).json({
          error: 'Access Denied',
          message: 'Request blocked by SecureWatch.',
          requestId: snapshot.requestId,
          securewatch: {
            action: decision.action,
            score: decision.score,
            severity: decision.severity,
            attackTypes: decision.attackTypes,
            reason: decision.reason
          }
        });
      }

      return next();
    } catch (error) {
      if (typeof options.onError === 'function') {
        options.onError(error, req);
      }

      if (failOpen) {
        return next();
      }

      return res.status(503).json({
        error: 'Security Inspection Unavailable',
        message: 'SecureWatch collector could not inspect the request.'
      });
    }
  };
}

module.exports = securewatchMiddleware;