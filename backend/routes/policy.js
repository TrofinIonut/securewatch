const express = require('express');

const {
  defaultPolicy,
  loadPolicy,
  savePolicy,
  resetPolicy
} = require('../services/securityPolicyStore');

const { addAuditEvent } = require('../services/auditLogStore');

const router = express.Router();

router.get('/', async (req, res) => {
  const policy = await loadPolicy();

  res.json({
    success: true,
    policy
  });
});

router.get('/defaults', (req, res) => {
  res.json({
    success: true,
    policy: defaultPolicy()
  });
});

router.put('/', async (req, res) => {
  const before = await loadPolicy();
  const policy = await savePolicy(req.body || {}, req.user);

  await addAuditEvent({
    action: 'policy.updated',
    type: 'policy',
    severity: 'success',
    entityType: 'security_policy',
    entityId: 'active',
    message: 'Security policy was updated.',
    metadata: {
      before,
      after: policy
    }
  }, req);

  res.json({
    success: true,
    message: 'Security policy updated successfully.',
    policy
  });
});

router.post('/reset', async (req, res) => {
  const before = await loadPolicy();
  const policy = await resetPolicy(req.user);

  await addAuditEvent({
    action: 'policy.reset',
    type: 'policy',
    severity: 'warning',
    entityType: 'security_policy',
    entityId: 'active',
    message: 'Security policy was reset to defaults.',
    metadata: {
      before,
      after: policy
    }
  }, req);

  res.json({
    success: true,
    message: 'Security policy reset to defaults.',
    policy
  });
});

router.get('/summary', async (req, res) => {
  const policy = await loadPolicy();

  res.json({
    success: true,
    summary: {
      protectionMode: policy.protectionMode,
      autoBlockEnabled: policy.autoBlockEnabled,
      blockRequestScore: policy.blockRequestScore,
      blockIpScore: policy.blockIpScore,
      blockIpAfterAttacks: policy.blockIpAfterAttacks,
      alertThreshold: policy.alertThreshold,
      activeModules: {
        rateLimit: policy.rateLimitEnabled,
        csrf: policy.csrfProtectionEnabled,
        learningModel: policy.learningModelEnabled,
        signatures: policy.signatureDetectionEnabled,
        behaviorAnalysis: policy.behaviorAnalysisEnabled,
        honeypots: policy.honeypotMonitoringEnabled
      },
      updatedAt: policy.updatedAt,
      updatedBy: policy.updatedBy
    }
  });
});

module.exports = router;