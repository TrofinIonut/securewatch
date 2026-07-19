const AttackLog = require('../models/AttackLog');
const LearningModel = require('../models/LearningModel');

const DEFAULT_THRESHOLD = Number(process.env.LEARNING_MODEL_THRESHOLD || 0.7);

const defaultWeights = {
  hasStaticAttackPattern: 2.1,

  hasSql: 1.8,
  hasXss: 1.5,
  hasPathTraversal: 2.0,
  hasCommandInjection: 2.2,
  hasNoSql: 1.4,
  hasLdap: 1.2,
  hasSsti: 1.8,
  hasXxe: 1.8,
  hasFileUploadAbuse: 1.5,

  isStateChanging: 0.5,
  longBody: 0.3,
  longQuery: 0.2,

  suspiciousUserAgent: 0.8,
  suspiciousEndpoint: 0.6,
  signatureKnown: 1.2,

  highRequestVelocity: 1.0,
  highPathDiversity: 1.2,
  missingReferer: 0.3,
  missingAcceptLanguage: 0.2,
  honeypotTriggered: 2.4
};

const featureDescriptions = {
  hasStaticAttackPattern: 'A deterministic detection rule or known attack type matched the request.',

  hasSql: 'The request contains SQL injection indicators or was classified as SQL Injection.',
  hasXss: 'The request contains XSS indicators or was classified as XSS.',
  hasPathTraversal: 'The request contains path traversal indicators or was classified as Path Traversal.',
  hasCommandInjection: 'The request contains command injection indicators or was classified as Command Injection.',
  hasNoSql: 'The request contains NoSQL injection indicators or was classified as NoSQL Injection.',
  hasLdap: 'The request contains LDAP injection indicators or was classified as LDAP Injection.',
  hasSsti: 'The request contains server-side template injection indicators or was classified as SSTI.',
  hasXxe: 'The request contains XML external entity indicators or was classified as XXE.',
  hasFileUploadAbuse: 'The request contains malicious upload indicators or was classified as File Upload Abuse.',

  isStateChanging: 'The request uses a state-changing HTTP method.',
  longBody: 'The request body is unusually long.',
  longQuery: 'The query string is unusually long.',

  suspiciousUserAgent: 'The user-agent resembles automation, scanning, or security testing tools.',
  suspiciousEndpoint: 'The endpoint name suggests a sensitive or security-relevant target.',
  signatureKnown: 'The request matched a previously seen attack signature.',

  highRequestVelocity: 'The source produced many requests in a short time window.',
  highPathDiversity: 'The source accessed many different paths in a short time window.',
  missingReferer: 'A state-changing request is missing a Referer header.',
  missingAcceptLanguage: 'The request is missing an Accept-Language header.',
  honeypotTriggered: 'The request accessed a honeypot endpoint.'
};

function sigmoid(value) {
  return 1 / (1 + Math.exp(-value));
}

function safeJson(value) {
  try {
    return JSON.stringify(value || {});
  } catch (error) {
    return '';
  }
}

function normalizeText(value) {
  if (value === undefined || value === null) {
    return '';
  }

  return String(value).toLowerCase();
}

function getHeader(req, field) {
  if (!req || typeof req.get !== 'function') {
    return '';
  }

  return req.get(field) || '';
}

function uniqueStrings(values) {
  return Array.from(
    new Set(
      values
        .flat()
        .filter(Boolean)
        .map(value => String(value))
    )
  );
}

function getDetectedAttackNames(context) {
  const names = [];

  if (Array.isArray(context.detectedAttacks)) {
    names.push(...context.detectedAttacks);
  }

  if (Array.isArray(context.req?.detectedAttacks)) {
    names.push(...context.req.detectedAttacks);
  }

  if (Array.isArray(context.req?.attackTypes)) {
    names.push(...context.req.attackTypes);
  }

  if (Array.isArray(context.attackTypes)) {
    names.push(...context.attackTypes);
  }

  if (Array.isArray(context.matchedRules)) {
    names.push(...context.matchedRules.map(rule => rule.attackType));
    names.push(...context.matchedRules.map(rule => rule.id));
  }

  if (Array.isArray(context.behaviorFindings)) {
    names.push(...context.behaviorFindings.map(finding => finding.attackType));
    names.push(...context.behaviorFindings.map(finding => finding.id));
  }

  if (context.attackType) {
    names.push(context.attackType);
  }

  return uniqueStrings(names).map(name => name.toLowerCase());
}

function textContainsAny(text, patterns) {
  return patterns.some(pattern => pattern.test(text));
}

function attackNameContains(attackNames, values) {
  return attackNames.some(name => {
    return values.some(value => name.includes(value));
  });
}

function buildFeatureContext({
  req,
  detectedAttacks,
  bodyStr,
  queryString,
  headersString,
  existingSignature,
  behavioralData,
  log
}) {
  const payload = log?.payload || {};

  const bodyText = bodyStr !== undefined
    ? bodyStr
    : typeof payload.body === 'string'
      ? payload.body
      : safeJson(payload.body || {});

  const queryText = queryString !== undefined
    ? queryString
    : typeof payload.query === 'string'
      ? payload.query
      : Object.entries(payload.query || {})
          .map(([key, value]) => `${key}=${value}`)
          .join('&');

  const headerText = headersString !== undefined
    ? headersString
    : safeJson(payload.headers || {});

  const previewText = [
    payload.url,
    payload.rawPreview,
    payload.normalizedPreview,
    log?.recommendation,
    safeJson(log?.evidence || []),
    safeJson(log?.matchedRules || []),
    safeJson(log?.behaviorFindings || []),
    safeJson(log?.riskReasons || [])
  ].join(' ');

  const combinedText = normalizeText([
    bodyText,
    queryText,
    headerText,
    previewText
  ].join(' '));

  const method = normalizeText(req?.method || log?.method || 'GET');
  const path = normalizeText(req?.path || log?.endpoint || '');
  const userAgent = normalizeText(
    getHeader(req, 'user-agent') ||
    log?.userAgent ||
    payload.headers?.['user-agent'] ||
    payload.headers?.['User-Agent'] ||
    ''
  );

  const referer = normalizeText(
    getHeader(req, 'referer') ||
    getHeader(req, 'referrer') ||
    payload.headers?.referer ||
    payload.headers?.referrer ||
    ''
  );

  const acceptLanguage = normalizeText(
    getHeader(req, 'accept-language') ||
    payload.headers?.['accept-language'] ||
    ''
  );

  const attackNames = getDetectedAttackNames({
    req,
    detectedAttacks,
    attackTypes: log?.attackTypes,
    attackType: log?.attackType,
    matchedRules: log?.matchedRules,
    behaviorFindings: log?.behaviorFindings
  });

  const behaviorFindings = Array.isArray(log?.behaviorFindings)
    ? log.behaviorFindings
    : [];

  const behaviorNames = behaviorFindings.map(finding => {
    return normalizeText(`${finding.id || ''} ${finding.attackType || ''}`);
  });

  return {
    req,
    log,
    method,
    path,
    userAgent,
    referer,
    acceptLanguage,
    bodyText: normalizeText(bodyText),
    queryText: normalizeText(queryText),
    headerText: normalizeText(headerText),
    combinedText,
    attackNames,
    behaviorNames,
    existingSignature,
    behavioralData: behavioralData || {},
    hasKnownSignature: Boolean(existingSignature || log?.signature)
  };
}

const featureDefinitions = {
  hasStaticAttackPattern: (context) => {
    return (
      context.attackNames.length > 0 ||
      Array.isArray(context.log?.matchedRules) && context.log.matchedRules.length > 0 ||
      Array.isArray(context.log?.evidence) && context.log.evidence.length > 0
    ) ? 1 : 0;
  },

  hasSql: (context) => {
    if (attackNameContains(context.attackNames, ['sql injection', 'sqli', 'sqli-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\bunion\s+(all\s+)?select\b/i,
      /\bselect\b[\s\S]{0,120}\bfrom\b/i,
      /;\s*(drop|delete|insert|update|alter|truncate)\b/i,
      /(\bor\b|\band\b)\s+['"]?\d+['"]?\s*=\s*['"]?\d+['"]?/i,
      /\bextractvalue\s*\(/i,
      /\bupdatexml\s*\(/i,
      /\bsleep\s*\(/i,
      /\bbenchmark\s*\(/i,
      /\bload_file\s*\(/i,
      /\binto\s+outfile\b/i
    ]) ? 1 : 0;
  },

  hasXss: (context) => {
    if (attackNameContains(context.attackNames, ['xss', 'cross-site scripting'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /<script\b/i,
      /<iframe\b/i,
      /<img\b[^>]*onerror\s*=/i,
      /<svg\b[^>]*onload\s*=/i,
      /\bon\w+\s*=/i,
      /javascript\s*:/i,
      /\bdocument\.cookie\b/i,
      /\balert\s*\(/i,
      /\bprompt\s*\(/i,
      /\bconfirm\s*\(/i
    ]) ? 1 : 0;
  },

  hasPathTraversal: (context) => {
    if (attackNameContains(context.attackNames, ['path traversal', 'trav-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\.\.\//i,
      /\.\.\\/i,
      /%2e%2e%2f/i,
      /%2e%2e%5c/i,
      /\/etc\/passwd/i,
      /\/etc\/shadow/i,
      /windows\/system32/i,
      /boot\.ini/i,
      /win\.ini/i
    ]) ? 1 : 0;
  },

  hasCommandInjection: (context) => {
    if (attackNameContains(context.attackNames, ['command injection', 'cmd-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /[;&|`]\s*(bash|sh|cmd|powershell|wget|curl|nc|netcat|python|perl|ruby)\b/i,
      /(\||;|&&|\|\|)\s*(cat|ls|dir|whoami|id|uname|ifconfig|ipconfig|net\s+user)\b/i,
      /\$\([^)]+\)/i,
      /`[^`]+`/i,
      /\bbash\s+-i\b/i,
      /\/dev\/tcp\/\d{1,3}/i
    ]) ? 1 : 0;
  },

  hasNoSql: (context) => {
    if (attackNameContains(context.attackNames, ['nosql injection', 'nosql-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\$where/i,
      /\$gt/i,
      /\$lt/i,
      /\$ne/i,
      /\$regex/i,
      /\$nin/i,
      /\$in/i,
      /this\.[a-z0-9_]+\s*==/i
    ]) ? 1 : 0;
  },

  hasLdap: (context) => {
    if (attackNameContains(context.attackNames, ['ldap injection', 'ldap-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\*\)\s*\(/i,
      /\)\s*\|\s*\(/i,
      /\)\s*&\s*\(/i,
      /\(uid=\*\)/i,
      /objectclass\s*=/i,
      /userpassword\s*=/i
    ]) ? 1 : 0;
  },

  hasSsti: (context) => {
    if (attackNameContains(context.attackNames, ['ssti', 'template injection', 'ssti-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\{\{[\s\S]{1,200}\}\}/i,
      /\{%[\s\S]{1,200}%\}/i,
      /\$\{[\s\S]{1,200}\}/i,
      /<%=?[\s\S]{1,200}%>/i,
      /__class__/i,
      /__bases__/i,
      /__mro__/i,
      /__globals__/i,
      /__subclasses__/i
    ]) ? 1 : 0;
  },

  hasXxe: (context) => {
    if (attackNameContains(context.attackNames, ['xxe', 'xml external entity', 'xxe-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /<!doctype\s+[^>]*\[/i,
      /<!entity\s+[^>]*system/i,
      /<!entity\s+[^>]*public/i,
      /file:\/\//i,
      /php:\/\//i,
      /expect:\/\//i
    ]) ? 1 : 0;
  },

  hasFileUploadAbuse: (context) => {
    if (attackNameContains(context.attackNames, ['file upload abuse', 'upload-'])) {
      return 1;
    }

    return textContainsAny(context.combinedText, [
      /\.(php|php5|phtml|jsp|asp|aspx|exe|sh|bat|cmd|dll|py|rb)\b/i,
      /<\?php/i,
      /<%[@=!]?/i,
      /<jsp:/i,
      /\b(webshell|backdoor)\b/i,
      /\b(eval|exec|system|passthru|shell_exec)\s*\(/i
    ]) ? 1 : 0;
  },

  isStateChanging: (context) => {
    return ['post', 'put', 'patch', 'delete'].includes(context.method) ? 1 : 0;
  },

  longBody: (context) => {
    return context.bodyText.length > 150 ? 1 : 0;
  },

  longQuery: (context) => {
    return context.queryText.length > 80 ? 1 : 0;
  },

  suspiciousUserAgent: (context) => {
    return /curl|python|httpclient|java|wget|powershell|bot|spider|crawler|scrapy|sqlmap|nikto|hydra|securewatch-simulator/i.test(context.userAgent) ? 1 : 0;
  },

  suspiciousEndpoint: (context) => {
    return /admin|config|debug|php|exec|sql|db|login|auth|token|upload|file|search|query|xml|ldap|template|nosql/i.test(context.path) ? 1 : 0;
  },

  signatureKnown: (context) => {
    return context.hasKnownSignature ? 1 : 0;
  },

  highRequestVelocity: (context) => {
    return (
      context.behavioralData?.highVelocity ||
      context.behaviorNames.some(name => name.includes('velocity'))
    ) ? 1 : 0;
  },

  highPathDiversity: (context) => {
    return (
      context.behavioralData?.highPathDiversity ||
      context.behaviorNames.some(name => name.includes('scanning') || name.includes('path diversity'))
    ) ? 1 : 0;
  },

  missingReferer: (context) => {
    return (
      context.isStateChanging &&
      !context.referer
    ) ? 1 : 0;
  },

  missingAcceptLanguage: (context) => {
    return !context.acceptLanguage ? 1 : 0;
  },

  honeypotTriggered: (context) => {
    return (
      context.behavioralData?.honeypotTriggered ||
      attackNameContains(context.attackNames, ['honeypot']) ||
      context.behaviorNames.some(name => name.includes('honeypot'))
    ) ? 1 : 0;
  }
};

function extractFeaturesFromRequest(
  req,
  detectedAttacks = [],
  bodyStr = '',
  queryString = '',
  headersString = '',
  existingSignature = null,
  behavioralData = {}
) {
  const context = buildFeatureContext({
    req,
    detectedAttacks,
    bodyStr,
    queryString,
    headersString,
    existingSignature,
    behavioralData
  });

  const featureVector = {};

  Object.keys(featureDefinitions).forEach(featureName => {
    try {
      featureVector[featureName] = featureDefinitions[featureName](context) ? 1 : 0;
    } catch (error) {
      featureVector[featureName] = 0;
    }
  });

  return featureVector;
}

function extractFeaturesFromLog(log) {
  const req = {
    method: log.method || 'GET',
    path: log.endpoint || '',
    detectedAttacks: uniqueStrings([
      log.attackTypes || [],
      log.attackType ? [log.attackType] : [],
      (log.matchedRules || []).map(rule => rule.attackType),
      (log.behaviorFindings || []).map(finding => finding.attackType)
    ]),
    attackTypes: log.attackTypes || [],
    get: (field) => {
      const headers = log.payload?.headers || {};
      const lowerField = String(field || '').toLowerCase();

      if (lowerField === 'user-agent') {
        return log.userAgent || headers['user-agent'] || headers['User-Agent'] || '';
      }

      if (lowerField === 'referer' || lowerField === 'referrer') {
        return headers.referer || headers.referrer || '';
      }

      if (lowerField === 'accept-language') {
        return headers['accept-language'] || '';
      }

      return headers[lowerField] || '';
    }
  };

  const payload = log.payload || {};

  const bodyStr = typeof payload.body === 'string'
    ? payload.body
    : safeJson(payload.body || {});

  const queryString = typeof payload.query === 'string'
    ? payload.query
    : Object.entries(payload.query || {})
        .map(([key, value]) => `${key}=${value}`)
        .join('&');

  const headersString = safeJson(payload.headers || {});

  return extractFeaturesFromRequest(
    req,
    req.detectedAttacks,
    bodyStr,
    queryString,
    headersString,
    log.signature ? { hash: log.signature } : null,
    {
      highVelocity: (log.behaviorFindings || []).some(finding => {
        const text = normalizeText(`${finding.id || ''} ${finding.attackType || ''}`);
        return text.includes('velocity');
      }),
      highPathDiversity: (log.behaviorFindings || []).some(finding => {
        const text = normalizeText(`${finding.id || ''} ${finding.attackType || ''}`);
        return text.includes('scanning') || text.includes('path diversity');
      }),
      honeypotTriggered: (log.behaviorFindings || []).some(finding => {
        const text = normalizeText(`${finding.id || ''} ${finding.attackType || ''}`);
        return text.includes('honeypot');
      })
    }
  );
}

function getActiveWeights(model) {
  return {
    ...defaultWeights,
    ...(model.weights || {})
  };
}

function calculateRawScore(featureVector, weights, bias) {
  let score = Number(bias || 0);

  Object.entries(featureVector).forEach(([featureName, value]) => {
    const weight = Number(weights[featureName] || 0);
    score += weight * value;
  });

  return score;
}

function getFeatureContributions(featureVector, weights) {
  return Object.entries(featureVector)
    .map(([featureName, value]) => {
      const weight = Number(weights[featureName] || 0);

      return {
        feature: featureName,
        value,
        weight,
        contribution: Number((value * weight).toFixed(4)),
        description: featureDescriptions[featureName] || ''
      };
    })
    .filter(item => item.value !== 0 || item.weight !== 0)
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
}

async function getModel() {
  let model = await LearningModel.findOne({ modelName: 'default' });

  if (!model) {
    model = new LearningModel({
      modelName: 'default',
      weights: { ...defaultWeights },
      bias: 0,
      threshold: DEFAULT_THRESHOLD,
      trainedAt: new Date().toISOString(),
      stats: {
        labeledLogs: 0,
        positiveLogs: 0,
        negativeLogs: 0,
        lastTrainedAt: null
      }
    });

    await model.save();
    return model;
  }

  let changed = false;

  if (!model.weights || typeof model.weights !== 'object') {
    model.weights = {};
    changed = true;
  }

  Object.entries(defaultWeights).forEach(([featureName, weight]) => {
    if (model.weights[featureName] === undefined) {
      model.weights[featureName] = weight;
      changed = true;
    }
  });

  if (model.threshold === undefined || model.threshold === null) {
    model.threshold = DEFAULT_THRESHOLD;
    changed = true;
  }

  if (!model.stats || typeof model.stats !== 'object') {
    model.stats = {};
    changed = true;
  }

  if (!model.trainedAt) {
    model.trainedAt = new Date().toISOString();
    changed = true;
  }

  if (changed) {
    await model.save();
  }

  return model;
}

async function scoreRequest(
  req,
  detectedAttacks = [],
  bodyStr = '',
  queryString = '',
  headersString = '',
  existingSignature = null,
  behavioralData = {}
) {
  const model = await getModel();

  const featureVector = extractFeaturesFromRequest(
    req,
    detectedAttacks,
    bodyStr,
    queryString,
    headersString,
    existingSignature,
    behavioralData
  );

  const weights = getActiveWeights(model);
  const rawScore = calculateRawScore(featureVector, weights, model.bias || 0);
  const probability = sigmoid(rawScore);

  return {
    probability,
    rawScore,
    threshold: Number(model.threshold || DEFAULT_THRESHOLD),
    isSuspicious: probability >= Number(model.threshold || DEFAULT_THRESHOLD),
    features: featureVector,
    featureContributions: getFeatureContributions(featureVector, weights),
    model
  };
}

function calculateTrainingWeights(labeledLogs) {
  const positiveLogs = labeledLogs.filter(log => log.feedback === 'confirmed_attack');
  const negativeLogs = labeledLogs.filter(log => log.feedback === 'false_positive');

  const featureCounts = {};
  const featureTotals = {
    positive: positiveLogs.length,
    negative: negativeLogs.length
  };

  Object.keys(featureDefinitions).forEach(featureName => {
    featureCounts[featureName] = {
      positive: 0,
      negative: 0
    };
  });

  labeledLogs.forEach(log => {
    const vector = extractFeaturesFromLog(log);
    const label = log.feedback === 'confirmed_attack' ? 'positive' : 'negative';

    Object.entries(vector).forEach(([featureName, value]) => {
      if (value) {
        featureCounts[featureName][label] += 1;
      }
    });
  });

  const weights = {};

  Object.entries(featureCounts).forEach(([featureName, counts]) => {
    const positiveRate = (counts.positive + 1) / (featureTotals.positive + 2);
    const negativeRate = (counts.negative + 1) / (featureTotals.negative + 2);
    const trainedWeight = Math.log(positiveRate / negativeRate);

    weights[featureName] = Number(trainedWeight.toFixed(4));
  });

  const bias = Number(
    Math.log((featureTotals.positive + 1) / (featureTotals.negative + 1)).toFixed(4)
  );

  return {
    weights,
    bias,
    featureCounts,
    featureTotals
  };
}

async function trainModel() {
  const labeledLogs = await AttackLog.find({
    feedback: { $in: ['false_positive', 'confirmed_attack'] }
  });

  if (labeledLogs.length === 0) {
    return {
      success: false,
      message: 'No feedback-labeled logs found. Please tag false positives or confirmed attacks first.'
    };
  }

  const positiveLogs = labeledLogs.filter(log => log.feedback === 'confirmed_attack');
  const negativeLogs = labeledLogs.filter(log => log.feedback === 'false_positive');

  if (positiveLogs.length === 0 || negativeLogs.length === 0) {
    return {
      success: false,
      message: 'Training requires both confirmed attack and false positive labels.'
    };
  }

  const training = calculateTrainingWeights(labeledLogs);
  const model = await getModel();

  model.weights = {
    ...defaultWeights,
    ...training.weights
  };

  model.bias = training.bias;
  model.threshold = DEFAULT_THRESHOLD;
  model.trainedAt = new Date().toISOString();
  model.stats = {
    labeledLogs: labeledLogs.length,
    positiveLogs: training.featureTotals.positive,
    negativeLogs: training.featureTotals.negative,
    lastTrainedAt: model.trainedAt,
    featureCounts: training.featureCounts
  };

  await model.save();

  return {
    success: true,
    message: 'Learning model trained successfully.',
    stats: model.stats,
    weights: model.weights,
    bias: model.bias,
    threshold: model.threshold
  };
}

module.exports = {
  getModel,
  scoreRequest,
  trainModel,
  extractFeaturesFromRequest,
  extractFeaturesFromLog
};