const express = require('express');

const {
  validateApiKey,
  recordIntegrationDecision
} = require('../services/integrationStore');

const { inspectExternalRequest } = require('../services/externalInspectionService');

const router = express.Router();

function getApiKey(req) {
  const directKey =
    req.get('x-securewatch-api-key') ||
    req.get('x-api-key') ||
    '';

  if (directKey) {
    return directKey;
  }

  const authorization = req.get('authorization') || '';

  if (authorization.startsWith('Bearer ')) {
    return authorization.slice('Bearer '.length).trim();
  }

  return '';
}

router.get('/health', (req, res) => {
  res.json({
    success: true,
    service: 'SecureWatch Collector',
    status: 'OK',
    timestamp: new Date().toISOString(),
    requestId: req.id || null
  });
});

router.post('/inspect', async (req, res, next) => {
  try {
    const apiKey = getApiKey(req);
    const validation = await validateApiKey(apiKey);

    if (!validation.ok) {
      return res.status(401).json({
        success: false,
        message: validation.reason === 'integration_disabled'
          ? 'Integration is disabled.'
          : 'Invalid SecureWatch integration API key.',
        code: validation.reason,
        requestId: req.id || null
      });
    }

    const snapshot = req.body || {};

    const decision = await inspectExternalRequest({
      snapshot,
      integration: validation.integration,
      io: req.app?.locals?.io || null
    });

    await recordIntegrationDecision(validation.integration.id, decision);

    return res.json({
      success: true,
      decision,
      requestId: req.id || null
    });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;