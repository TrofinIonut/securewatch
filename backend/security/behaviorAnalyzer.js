const { HONEYPOT_PATHS } = require('./attackRules');

const MAX_MAP_SIZE = 3000;
const MAX_TRACKED_PATH_LENGTH = 256;

function boundedInteger(value, fallback, min, max) {
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? Math.min(Math.max(parsed, min), max) : fallback;
}

const VELOCITY_WINDOW_MS = boundedInteger(process.env.SECUREWATCH_VELOCITY_WINDOW_MS, 60 * 1000, 5 * 1000, 60 * 60 * 1000);
const VELOCITY_THRESHOLD = boundedInteger(process.env.SECUREWATCH_VELOCITY_THRESHOLD, 30, 5, 10000);

const PATH_DIVERSITY_THRESHOLD = boundedInteger(process.env.SECUREWATCH_PATH_DIVERSITY_THRESHOLD, 10, 1, 40);
const MAX_PATHS_PER_IP = PATH_DIVERSITY_THRESHOLD + 10;

const LOGIN_WINDOW_MS = boundedInteger(process.env.SECUREWATCH_LOGIN_WINDOW_MS, 5 * 60 * 1000, 30 * 1000, 60 * 60 * 1000);
const LOGIN_THRESHOLD = boundedInteger(process.env.SECUREWATCH_LOGIN_THRESHOLD, 5, 2, 100);

const MAX_INPUT_LENGTH = boundedInteger(process.env.SECUREWATCH_MAX_INPUT_LENGTH, 5000, 512, 50000);

const requestVelocity = new Map();
const loginAttempts = new Map();

function enforceMapLimit(map) {
  if (map.size <= MAX_MAP_SIZE) {
    return;
  }

  const firstKey = map.keys().next().value;

  if (firstKey !== undefined) {
    map.delete(firstKey);
  }
}

function cleanupOldEntries() {
  const oneHourAgo = Date.now() - 60 * 60 * 1000;

  for (const [ip, data] of requestVelocity.entries()) {
    if (data.firstSeen < oneHourAgo) {
      requestVelocity.delete(ip);
    }
  }

  for (const [ip, data] of loginAttempts.entries()) {
    if (data.firstSeen < oneHourAgo) {
      loginAttempts.delete(ip);
    }
  }
}

const cleanupTimer = setInterval(cleanupOldEntries, 10 * 60 * 1000);
if (typeof cleanupTimer.unref === 'function') {
  cleanupTimer.unref();
}

function createFinding({
  id,
  attackType,
  category,
  severity,
  score,
  description,
  evidence
}) {
  return {
    id,
    attackType,
    category,
    severity,
    score,
    description,
    evidence: Array.isArray(evidence) ? evidence : [evidence]
  };
}

function isHoneypotPath(path) {
  const normalizedPath = String(path || '').toLowerCase();

  return HONEYPOT_PATHS.some(honeypotPath => {
    return normalizedPath === honeypotPath || normalizedPath.startsWith(`${honeypotPath}/`);
  });
}

function analyzeRequestVelocity(ip, path) {
  const now = Date.now();
  let data = requestVelocity.get(ip);

  if (!data || now - data.firstSeen > VELOCITY_WINDOW_MS) {
    data = {
      count: 0,
      firstSeen: now,
      paths: new Set()
    };
  }

  data.count += 1;
  const pathKey = String(path || '/').slice(0, MAX_TRACKED_PATH_LENGTH);
  if (data.paths.size < MAX_PATHS_PER_IP || data.paths.has(pathKey)) {
    data.paths.add(pathKey);
  }

  requestVelocity.set(ip, data);
  enforceMapLimit(requestVelocity);

  const findings = [];

  if (data.count > VELOCITY_THRESHOLD) {
    findings.push(createFinding({
      id: 'BEHAVIOR-VELOCITY',
      attackType: 'High Request Velocity',
      category: 'Behavioral Analysis',
      severity: 'medium',
      score: 55,
      description: 'The same client sent too many requests in a short time window.',
      evidence: {
        location: 'request_rate',
        value: `${data.count} requests in ${Math.round(VELOCITY_WINDOW_MS / 1000)} seconds`
      }
    }));
  }

  if (data.paths.size > PATH_DIVERSITY_THRESHOLD) {
    findings.push(createFinding({
      id: 'BEHAVIOR-SCANNING',
      attackType: 'Endpoint Scanning',
      category: 'Behavioral Analysis',
      severity: 'high',
      score: 72,
      description: 'The same client accessed many different endpoints in a short time window.',
      evidence: {
        location: 'path_diversity',
        value: `${data.paths.size} unique paths in ${Math.round(VELOCITY_WINDOW_MS / 1000)} seconds`
      }
    }));
  }

  return {
    findings,
    velocityData: {
      count: data.count,
      pathCount: data.paths.size,
      firstSeen: data.firstSeen
    }
  };
}

function analyzeLoginAttempts(ip, path) {
  if (!String(path || '').toLowerCase().includes('/login')) {
    return [];
  }

  const now = Date.now();
  let data = loginAttempts.get(ip);

  if (!data || now - data.firstSeen > LOGIN_WINDOW_MS) {
    data = {
      count: 0,
      firstSeen: now
    };
  }

  data.count += 1;
  loginAttempts.set(ip, data);
  enforceMapLimit(loginAttempts);

  if (data.count <= LOGIN_THRESHOLD) {
    return [];
  }

  return [
    createFinding({
      id: 'BEHAVIOR-BRUTE-FORCE',
      attackType: 'Brute Force',
      category: 'Authentication Abuse',
      severity: 'high',
      score: 82,
      description: 'Repeated login attempts were detected from the same client.',
      evidence: {
        location: 'login_attempts',
        value: `${data.count} login attempts in ${Math.round(LOGIN_WINDOW_MS / 1000)} seconds`
      }
    })
  ];
}

function analyzeHeaders(req) {
  const findings = [];

  const userAgent = req.get('user-agent') || '';
  const acceptLanguage = req.get('accept-language') || '';
  const referer = req.get('referer') || req.get('referrer') || '';

  if (/curl|python|httpclient|java|wget|powershell|bot|spider|crawler|scrapy|sqlmap|nikto|hydra/i.test(userAgent)) {
    findings.push(createFinding({
      id: 'BEHAVIOR-SUSPICIOUS-UA',
      attackType: 'Suspicious User-Agent',
      category: 'Behavioral Analysis',
      severity: 'medium',
      score: 48,
      description: 'The request used a user-agent commonly associated with scripts, scanners, or attack tools.',
      evidence: {
        location: 'headers.user-agent',
        value: userAgent || 'missing'
      }
    }));
  }

  if (!acceptLanguage && !req.path.startsWith('/api/')) {
    findings.push(createFinding({
      id: 'BEHAVIOR-MISSING-LANGUAGE',
      attackType: 'Header Anomaly',
      category: 'Behavioral Analysis',
      severity: 'low',
      score: 25,
      description: 'The request is missing Accept-Language, which can indicate scripted traffic.',
      evidence: {
        location: 'headers.accept-language',
        value: 'missing'
      }
    }));
  }

  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !referer && req.path.startsWith('/api/site')) {
    findings.push(createFinding({
      id: 'BEHAVIOR-MISSING-REFERER',
      attackType: 'State-Changing Request Anomaly',
      category: 'Behavioral Analysis',
      severity: 'medium',
      score: 45,
      description: 'A state-changing request did not include a Referer header.',
      evidence: {
        location: 'headers.referer',
        value: 'missing'
      }
    }));
  }

  return findings;
}

function analyzeHoneypot(path) {
  if (!isHoneypotPath(path)) {
    return [];
  }

  return [
    createFinding({
      id: 'BEHAVIOR-HONEYPOT',
      attackType: 'Honeypot Access',
      category: 'Reconnaissance',
      severity: 'critical',
      score: 95,
      description: 'The request accessed a known honeypot endpoint that legitimate users should not request.',
      evidence: {
        location: 'path',
        value: path
      }
    })
  ];
}

function analyzeInputSize(artifacts) {
  const findings = [];

  if (artifacts.lengths.url > MAX_INPUT_LENGTH) {
    findings.push(createFinding({
      id: 'BEHAVIOR-OVERSIZED-URL',
      attackType: 'Oversized Request',
      category: 'Protocol Abuse',
      severity: 'medium',
      score: 50,
      description: 'The request URL exceeded the configured maximum inspected input length.',
      evidence: {
        location: 'url.length',
        value: artifacts.lengths.url
      }
    }));
  }

  if (artifacts.lengths.body > MAX_INPUT_LENGTH) {
    findings.push(createFinding({
      id: 'BEHAVIOR-OVERSIZED-BODY',
      attackType: 'Oversized Request Body',
      category: 'Protocol Abuse',
      severity: 'medium',
      score: 55,
      description: 'The request body exceeded the configured maximum inspected input length.',
      evidence: {
        location: 'body.length',
        value: artifacts.lengths.body
      }
    }));
  }

  return findings;
}

function analyzeRequest({ req, ip, artifacts }) {
  const velocityResult = analyzeRequestVelocity(ip, artifacts.path);

  const findings = [
    ...analyzeHoneypot(artifacts.path),
    ...velocityResult.findings,
    ...analyzeLoginAttempts(ip, artifacts.path),
    ...analyzeHeaders(req),
    ...analyzeInputSize(artifacts)
  ];

  return {
    findings,
    metrics: {
      velocity: velocityResult.velocityData,
      limits: {
        velocityWindowMs: VELOCITY_WINDOW_MS,
        velocityThreshold: VELOCITY_THRESHOLD,
        pathDiversityThreshold: PATH_DIVERSITY_THRESHOLD,
        loginWindowMs: LOGIN_WINDOW_MS,
        loginThreshold: LOGIN_THRESHOLD,
        maxInputLength: MAX_INPUT_LENGTH
      }
    }
  };
}

function resetBehaviorState() {
  requestVelocity.clear();
  loginAttempts.clear();
}

function getBehaviorLimits() {
  return {
    maxTrackedClients: MAX_MAP_SIZE,
    maxPathsPerClient: MAX_PATHS_PER_IP,
    maxTrackedPathLength: MAX_TRACKED_PATH_LENGTH,
    maxInputLength: MAX_INPUT_LENGTH,
    velocityWindowMs: VELOCITY_WINDOW_MS,
    velocityThreshold: VELOCITY_THRESHOLD,
    pathDiversityThreshold: PATH_DIVERSITY_THRESHOLD,
    loginWindowMs: LOGIN_WINDOW_MS,
    loginThreshold: LOGIN_THRESHOLD
  };
}

module.exports = {
  analyzeRequest,
  resetBehaviorState,
  isHoneypotPath,
  getBehaviorLimits
};