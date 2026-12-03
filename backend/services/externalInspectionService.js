const AttackLog = require('../models/AttackLog');

const learningModel = require('./learningModel');
const { getPolicySync } = require('./securityPolicyStore');
const { getExistingSignature, buildAttackSignature, createIncident } = require('../security/incidentService');

const { buildRequestArtifacts } = require('../security/normalizer');
const { scanRequest, summarizeDetections } = require('../security/ruleEngine');
const { analyzeRequest } = require('../security/behaviorAnalyzer');
const { scoreRequest } = require('../security/riskScorer');
const { decideResponse } = require('../security/responsePolicy');
const { isWhitelisted, normalizeIP } = require('../middleware/ipBlocker');
const { getInspectionFailureMode } = require('../config/securityConfig');
const { logSafeError } = require('../security/safeError');

const ML_ONLY_THRESHOLD = 0.95;

function normalizeHeaders(headers = {}) {
  const normalized = {};

  Object.entries(headers || {}).forEach(([key, value]) => {
    normalized[String(key).toLowerCase()] = Array.isArray(value)
      ? value.join(', ')
      : String(value);
  });

  return normalized;
}

function getHeader(headers, field) {
  return headers[String(field || '').toLowerCase()] || '';
}

function getClientIpFromSnapshot(snapshot = {}) {
  // The trusted integration middleware supplies req.ip, already interpreted by
  // the source application's proxy configuration. Do not fall back to raw
  // X-Forwarded-For/X-Real-IP headers, which are client-controlled.
  const candidate = snapshot.ip || snapshot.clientIp || snapshot.sourceIp || '';
  const normalized = normalizeIP(candidate);
  return normalized === 'unknown' ? 'external-unknown' : normalized;
}

function createPseudoRequest(snapshot = {}, integration = {}) {
  const headers = normalizeHeaders(snapshot.headers || {});
  const method = String(snapshot.method || 'GET').toUpperCase();
  const path = String(snapshot.path || snapshot.url || '/');
  const originalUrl = String(snapshot.originalUrl || snapshot.url || path);

  return {
    id: snapshot.requestId || `external-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    method,
    path,
    originalUrl,
    url: originalUrl,
    query: snapshot.query || {},
    body: snapshot.body || {},
    params: snapshot.params || {},
    headers,
    ip: getClientIpFromSnapshot({
      ...snapshot,
      headers
    }),
    clientIp: getClientIpFromSnapshot({
      ...snapshot,
      headers
    }),
    externalIntegration: {
      id: integration.id,
      name: integration.name,
      mode: integration.mode,
      environment: integration.environment,
      targetBaseUrl: integration.targetBaseUrl
    },
    get: (field) => getHeader(headers, field),
    app: {
      locals: {}
    }
  };
}

function createMlSuspiciousFinding(mlResult) {
  return {
    id: 'ML-EXT-001',
    attackType: 'ML Suspicious Request',
    category: 'Adaptive Scoring',
    severity: 'medium',
    score: 62,
    description: 'The learning model classified this external request as suspicious.',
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
    logSafeError('External learning model scoring failed', error, req?.id);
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
    logSafeError('Could not count recent external IP incidents', error);
    return 0;
  }
}

function getPolicyForIntegration(integration = {}) {
  const basePolicy = getPolicySync() || {};

  if (integration.mode === 'monitor') {
    return {
      ...basePolicy,
      protectionMode: 'passive',
      autoBlockEnabled: false
    };
  }

  return basePolicy;
}

function buildBehaviorData(behaviorAnalysis, behaviorFindings) {
  return {
    highVelocity: behaviorAnalysis.metrics.velocity.count >
      behaviorAnalysis.metrics.limits.velocityThreshold,
    highPathDiversity: behaviorAnalysis.metrics.velocity.pathCount >
      behaviorAnalysis.metrics.limits.pathDiversityThreshold,
    honeypotTriggered: behaviorFindings.some(finding => finding.attackType === 'Honeypot Access')
  };
}

function shouldCreateMlFinding({ policy, ruleMatches, behaviorFindings, mlResult }) {
  return (
    policy.learningModelEnabled !== false &&
    ruleMatches.length === 0 &&
    behaviorFindings.length === 0 &&
    Number(mlResult?.probability || 0) >= ML_ONLY_THRESHOLD
  );
}

function enrichRiskReasonsWithIntegration(risk, policy, integration) {
  const nextRisk = {
    ...risk,
    riskReasons: Array.isArray(risk.riskReasons)
      ? [...risk.riskReasons]
      : []
  };

  nextRisk.riskReasons.push(`External integration: ${integration.name}`);
  nextRisk.riskReasons.push(`Integration mode: ${integration.mode}`);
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

function publicDecision(responseDecision, risk, detectionSummary, integration, incident = null) {
  const shouldBlock =
    responseDecision.shouldBlockRequest ||
    responseDecision.shouldBlockIP ||
    responseDecision.action === 'block_request' ||
    responseDecision.action === 'block_ip';

  return {
    integrationId: integration.id,
    integrationName: integration.name,
    integrationMode: integration.mode,
    action: responseDecision.action,
    allow: !shouldBlock,
    shouldBlock,
    shouldBlockRequest: Boolean(responseDecision.shouldBlockRequest),
    shouldBlockIP: Boolean(responseDecision.shouldBlockIP),
    shouldAlert: Boolean(responseDecision.shouldAlert),
    shouldLog: Boolean(responseDecision.shouldLog),
    statusCode: shouldBlock ? 403 : 200,
    score: Number(risk.score || 0),
    mlProbability: Number(risk.mlProbability || 0),
    severity: detectionSummary.severity || 'low',
    attackTypes: detectionSummary.attackTypes || [],
    categories: detectionSummary.categories || [],
    reason: responseDecision.reason,
    policyMode: responseDecision.policyMode,
    incidentId: incident?.attackLog?._id || null,
    timestamp: new Date().toISOString()
  };
}

async function inspectExternalRequest({ snapshot, integration, io = null }) {
  const policy = getPolicyForIntegration(integration);
  const pseudoReq = createPseudoRequest(snapshot, integration);
  const ip = pseudoReq.clientIp;

  pseudoReq.app = {
    locals: {
      io
    }
  };

  const artifacts = buildRequestArtifacts(pseudoReq);

  const ruleMatches = policy.signatureDetectionEnabled === false
    ? []
    : scanRequest(artifacts);

  const behaviorAnalysis = policy.behaviorAnalysisEnabled === false
    ? createDisabledBehaviorAnalysis()
    : analyzeRequest({
        req: pseudoReq,
        ip,
        artifacts
      });

  let behaviorFindings = Array.isArray(behaviorAnalysis.findings)
    ? behaviorAnalysis.findings
    : [];

  let detectionSummary = summarizeDetections(ruleMatches, behaviorFindings);

  const preliminarySignatureHash = buildAttackSignature(
    pseudoReq,
    detectionSummary,
    artifacts
  );

  const existingSignature = policy.signatureDetectionEnabled === false
    ? null
    : await getExistingSignature(preliminarySignatureHash);

  const mlResult = policy.learningModelEnabled === false
    ? createDisabledMlResult()
    : await safeScoreWithLearningModel({
        req: pseudoReq,
        detectionSummary,
        artifacts,
        existingSignature,
        behaviorData: buildBehaviorData(behaviorAnalysis, behaviorFindings)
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
    pseudoReq,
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

  const risk = enrichRiskReasonsWithIntegration(baseRisk, policy, integration);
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

  let incident = null;

  if (responseDecision.shouldLog) {
    incident = await createIncident({
      req: pseudoReq,
      io,
      ip,
      artifacts,
      ruleMatches,
      behaviorFindings,
      detectionSummary,
      risk,
      policy: {
        ...responseDecision,
        externalIntegration: {
          id: integration.id,
          name: integration.name,
          mode: integration.mode,
          environment: integration.environment
        }
      },
      mlResult,
      signatureHash
    });
  }

  return publicDecision(responseDecision, risk, detectionSummary, integration, incident);
}

module.exports = {
  inspectExternalRequest
};