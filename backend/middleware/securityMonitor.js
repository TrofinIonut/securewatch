const AttackLog = require('../models/AttackLog');

const { getClientIP, isWhitelisted } = require('./ipBlocker');
const learningModel = require('../services/learningModel');
const { getPolicySync } = require('../services/securityPolicyStore');
const { getInspectionFailureMode } = require('../config/securityConfig');
const { logSafeError } = require('../security/safeError');

const { buildRequestArtifacts } = require('../security/normalizer');
const { scanRequest, summarizeDetections } = require('../security/ruleEngine');
const { analyzeRequest } = require('../security/behaviorAnalyzer');
const { scoreRequest } = require('../security/riskScorer');
const { decideResponse } = require('../security/responsePolicy');
const {
  buildAttackSignature,
  getExistingSignature,
  createIncident
} = require('../security/incidentService');

const INTERNAL_PATH_PREFIXES = [
  '/api/auth',
  '/api/policy',
  '/api/users',
  '/api/diagnostics',
  '/api/workflow',
  '/api/alert-workflow',
  '/api/audit',
  '/api/security',
  '/api/simulator',
  '/health'
];

const STATIC_EXACT_PATHS = [
  '/favicon.ico',
  '/robots.txt',
  '/manifest.json',
  '/asset-manifest.json',
  '/logo192.png',
  '/logo512.png'
];

const STATIC_PATH_PREFIXES = [
  '/static/',
  '/assets/',
  '/images/',
  '/img/',
  '/css/',
  '/js/'
];

const DEFAULT_POLICY = {
  staticNoiseFilteringEnabled: true,
  learningModelEnabled: true,
  signatureDetectionEnabled: true,
  behaviorAnalysisEnabled: true,
  logSafeRequests: false,
  protectionMode: 'balanced'
};

const ML_ONLY_THRESHOLD = 0.95;

function getActivePolicy(req) {
  try {
    return {
      ...DEFAULT_POLICY,
      ...(req.securityPolicy || getPolicySync() || {})
    };
  } catch (error) {
    return { ...DEFAULT_POLICY };
  }
}

function isStaticBrowserPath(path) {
  const normalizedPath = String(path || '').toLowerCase();

  if (STATIC_EXACT_PATHS.includes(normalizedPath)) {
    return true;
  }

  return STATIC_PATH_PREFIXES.some(prefix => normalizedPath.startsWith(prefix));
}

function shouldSkipPath(path, policy) {
  const normalizedPath = String(path || '');

  if (INTERNAL_PATH_PREFIXES.some(prefix => normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`))) {
    return true;
  }

  if (policy.staticNoiseFilteringEnabled !== false && isStaticBrowserPath(normalizedPath)) {
    return true;
  }

  return false;
}

function createMlSuspiciousFinding(mlResult) {
  return {
    id: 'ML-001',
    attackType: 'ML Suspicious Request',
    category: 'Adaptive Scoring',
    severity: 'medium',
    score: 62,
    description: 'The learning model classified this request as suspicious based on extracted features.',
    evidence: [
      {
        location: 'learning_model.probability',
        value: Number(mlResult?.probability || 0)
      }
    ]
  };
}

function createDisabledMlResult() {
  return {
    probability: 0,
    rawScore: 0,
    threshold: 1,
    isSuspicious: false,
    features: {},
    featureContributions: [],
    disabledByPolicy: true
  };
}

function createDisabledBehaviorAnalysis() {
  return {
    findings: [],
    metrics: {
      velocity: {
        count: 0,
        pathCount: 0
      },
      limits: {
        velocityThreshold: Number.POSITIVE_INFINITY,
        pathDiversityThreshold: Number.POSITIVE_INFINITY
      }
    },
    disabledByPolicy: true
  };
}

async function safeScoreWithLearningModel({
  req,
  detectionSummary,
  artifacts,
  existingSignature,
  behaviorData
}) {
  try {
    return await learningModel.scoreRequest(
      req,
      detectionSummary.attackTypes,
      artifacts.bodyString,
      artifacts.queryString,
      artifacts.headersString,
      existingSignature,
      behaviorData
    );
  } catch (error) {
    logSafeError('Learning model scoring failed', error, req?.id);
    if (getInspectionFailureMode(process.env) === 'closed') {
      throw error;
    }

    return {
      probability: 0,
      rawScore: 0,
      threshold: 1,
      isSuspicious: false,
      features: {},
      featureContributions: [],
    };
  }
}

async function countRecentIpIncidents(ip) {
  if (!ip) {
    return 0;
  }

  try {
    const cutoff = Date.now() - 15 * 60 * 1000;

    const logs = await AttackLog.find({ ip })
      .sort({ timestamp: -1 })
      .limit(100)
      .exec();

    return logs.filter(log => {
      const timestamp = new Date(log.timestamp || log.createdAt || 0).getTime();
      return timestamp >= cutoff;
    }).length;
  } catch (error) {
    logSafeError('Could not count recent IP incidents', error);
    return 0;
  }
}

function enrichRiskReasonsWithPolicy(risk, policy) {
  const nextRisk = {
    ...risk,
    riskReasons: Array.isArray(risk.riskReasons)
      ? [...risk.riskReasons]
      : []
  };

  nextRisk.riskReasons.push(`Policy mode: ${policy.protectionMode || 'balanced'}`);

  if (policy.learningModelEnabled === false) {
    nextRisk.riskReasons.push('Learning model disabled by active policy');
  }

  if (policy.signatureDetectionEnabled === false) {
    nextRisk.riskReasons.push('Signature/rule detection disabled by active policy');
  }

  if (policy.behaviorAnalysisEnabled === false) {
    nextRisk.riskReasons.push('Behavior analysis disabled by active policy');
  }

  return nextRisk;
}

function shouldCreateMlFinding({ policy, ruleMatches, behaviorFindings, mlResult }) {
  return (
    policy.learningModelEnabled !== false &&
    ruleMatches.length === 0 &&
    behaviorFindings.length === 0 &&
    Number(mlResult?.probability || 0) >= ML_ONLY_THRESHOLD
  );
}

async function securityMonitor(req, res, next) {
  const path = req.path || '';
  const policy = getActivePolicy(req);

  if (shouldSkipPath(path, policy)) {
    return next();
  }

  const io = req.app?.locals?.io || null;
  const ip = getClientIP(req);
  req.clientIp = ip;

  try {
    const artifacts = buildRequestArtifacts(req);

    const ruleMatches = policy.signatureDetectionEnabled === false
      ? []
      : scanRequest(artifacts);

    const behaviorAnalysis = policy.behaviorAnalysisEnabled === false
      ? createDisabledBehaviorAnalysis()
      : analyzeRequest({
          req,
          ip,
          artifacts
        });

    let behaviorFindings = Array.isArray(behaviorAnalysis.findings)
      ? behaviorAnalysis.findings
      : [];

    let detectionSummary = summarizeDetections(ruleMatches, behaviorFindings);

    const preliminarySignatureHash = buildAttackSignature(
      req,
      detectionSummary,
      artifacts
    );

    const existingSignature = policy.signatureDetectionEnabled === false
      ? null
      : await getExistingSignature(preliminarySignatureHash);

    const mlResult = policy.learningModelEnabled === false
      ? createDisabledMlResult()
      : await safeScoreWithLearningModel({
          req,
          detectionSummary,
          artifacts,
          existingSignature,
          behaviorData: {
            highVelocity: behaviorAnalysis.metrics.velocity.count >
              behaviorAnalysis.metrics.limits.velocityThreshold,
            highPathDiversity: behaviorAnalysis.metrics.velocity.pathCount >
              behaviorAnalysis.metrics.limits.pathDiversityThreshold,
            honeypotTriggered: behaviorFindings.some(finding => finding.attackType === 'Honeypot Access')
          }
        });

    if (shouldCreateMlFinding({
      policy,
      ruleMatches,
      behaviorFindings,
      mlResult
    })) {
      behaviorFindings = [
        ...behaviorFindings,
        createMlSuspiciousFinding(mlResult)
      ];
    }

    detectionSummary = summarizeDetections(ruleMatches, behaviorFindings);

    const signatureHash = buildAttackSignature(
      req,
      detectionSummary,
      artifacts
    );

    const finalExistingSignature = policy.signatureDetectionEnabled === false
      ? null
      : signatureHash === preliminarySignatureHash
        ? existingSignature
        : await getExistingSignature(signatureHash);

    const baseRisk = scoreRequest({
      ruleMatches,
      behaviorFindings,
      detectionSummary,
      existingSignature: finalExistingSignature,
      mlResult
    });

    const risk = enrichRiskReasonsWithPolicy(baseRisk, policy);
    const sourceRecentAttackCount = await countRecentIpIncidents(ip);

    const responseDecision = decideResponse({
      ip,
      isWhitelisted: isWhitelisted(ip),
      ruleMatches,
      behaviorFindings,
      detectionSummary,
      risk,
      existingSignature: finalExistingSignature,
      securityPolicy: policy,
      sourceRecentAttackCount
    });

    if (!responseDecision.shouldLog) {
      return next();
    }

    res.setHeader('X-SecureWatch-Detected', 'true');
    res.setHeader(
      'X-SecureWatch-Detection-Type',
      detectionSummary.primaryAttackType || 'Suspicious Request'
    );
    res.setHeader(
      'X-SecureWatch-Action',
      responseDecision.action || 'log_only'
    );

    const incident = await createIncident({
      req,
      io,
      ip,
      artifacts,
      ruleMatches,
      behaviorFindings,
      detectionSummary,
      risk,
      policy: responseDecision,
      mlResult,
      signatureHash
    });

    if (responseDecision.shouldBlockRequest) {
      const production = process.env.NODE_ENV === 'production';

      return res.status(403).json({
        error: 'Access Denied',
        message: production
          ? 'Request blocked by SecureWatch.'
          : `Request blocked by SecureWatch: ${incident.attackLog.attackType}`,
        requestId: req.id || null,
        ...(production
          ? {}
          : {
              severity: incident.attackLog.severity,
              score: incident.attackLog.score,
              actionTaken: incident.attackLog.actionTaken,
              policyMode: responseDecision.policyMode,
              policyReason: responseDecision.reason,
              matchedRules: incident.attackLog.matchedRules
            })
      });
    }

    return next();
  } catch (error) {
    logSafeError('SecureWatch monitor error', error, req.id);

    if (getInspectionFailureMode(process.env) === 'closed') {
      res.setHeader('X-SecureWatch-Inspection', 'unavailable');
      return res.status(503).json({
        error: 'Security Inspection Unavailable',
        message: 'SecureWatch could not inspect this request. Please retry later.',
        requestId: req.id || null
      });
    }

    return next();
  }
}

module.exports = securityMonitor;