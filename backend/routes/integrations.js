const express = require('express');

const {
  VALID_MODES,
  VALID_ENVIRONMENTS,
  listIntegrations,
  getPublicIntegration,
  createIntegration,
  updateIntegration,
  setIntegrationActive,
  regenerateApiKey,
  deleteIntegration
} = require('../services/integrationStore');

const { addAuditEvent } = require('../services/auditLogStore');

const router = express.Router();

router.get('/modes', (req, res) => {
  res.json({
    success: true,
    modes: VALID_MODES,
    environments: VALID_ENVIRONMENTS
  });
});

router.get('/', async (req, res, next) => {
  try {
    const integrations = await listIntegrations();

    res.json({
      success: true,
      integrations
    });
  } catch (error) {
    next(error);
  }
});

router.get('/:id', async (req, res, next) => {
  try {
    const integration = await getPublicIntegration(req.params.id);

    if (!integration) {
      return res.status(404).json({
        success: false,
        message: 'Integration not found.'
      });
    }

    return res.json({
      success: true,
      integration
    });
  } catch (error) {
    return next(error);
  }
});

router.post('/', async (req, res) => {
  try {
    const result = await createIntegration(req.body || {}, req.user);

    await addAuditEvent({
      action: 'integration.created',
      type: 'integration',
      severity: 'success',
      entityType: 'integration',
      entityId: result.integration.id,
      message: `Integration ${result.integration.name} was created.`,
      metadata: {
        integration: result.integration
      }
    }, req);

    return res.status(201).json({
      success: true,
      message: 'Integration created successfully. Copy the API key now; it will not be shown again.',
      integration: result.integration,
      apiKey: result.apiKey
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not create integration.'
    });
  }
});

router.put('/:id', async (req, res) => {
  try {
    const before = await getPublicIntegration(req.params.id);
    const integration = await updateIntegration(req.params.id, req.body || {}, req.user);

    await addAuditEvent({
      action: 'integration.updated',
      type: 'integration',
      severity: 'success',
      entityType: 'integration',
      entityId: integration.id,
      message: `Integration ${integration.name} was updated.`,
      metadata: {
        before,
        after: integration
      }
    }, req);

    return res.json({
      success: true,
      message: 'Integration updated successfully.',
      integration
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not update integration.'
    });
  }
});

router.put('/:id/enable', async (req, res) => {
  try {
    const integration = await setIntegrationActive(req.params.id, true, req.user);

    await addAuditEvent({
      action: 'integration.enabled',
      type: 'integration',
      severity: 'success',
      entityType: 'integration',
      entityId: integration.id,
      message: `Integration ${integration.name} was enabled.`,
      metadata: {
        integration
      }
    }, req);

    return res.json({
      success: true,
      message: 'Integration enabled successfully.',
      integration
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not enable integration.'
    });
  }
});

router.put('/:id/disable', async (req, res) => {
  try {
    const integration = await setIntegrationActive(req.params.id, false, req.user);

    await addAuditEvent({
      action: 'integration.disabled',
      type: 'integration',
      severity: 'warning',
      entityType: 'integration',
      entityId: integration.id,
      message: `Integration ${integration.name} was disabled.`,
      metadata: {
        integration
      }
    }, req);

    return res.json({
      success: true,
      message: 'Integration disabled successfully.',
      integration
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not disable integration.'
    });
  }
});

router.post('/:id/regenerate-key', async (req, res) => {
  try {
    const result = await regenerateApiKey(req.params.id, req.user);

    await addAuditEvent({
      action: 'integration.api_key_regenerated',
      type: 'integration',
      severity: 'warning',
      entityType: 'integration',
      entityId: result.integration.id,
      message: `API key regenerated for integration ${result.integration.name}.`,
      metadata: {
        integration: result.integration
      }
    }, req);

    return res.json({
      success: true,
      message: 'API key regenerated. Copy the API key now; it will not be shown again.',
      integration: result.integration,
      apiKey: result.apiKey
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not regenerate API key.'
    });
  }
});

router.delete('/:id', async (req, res) => {
  try {
    const integration = await deleteIntegration(req.params.id);

    await addAuditEvent({
      action: 'integration.deleted',
      type: 'integration',
      severity: 'warning',
      entityType: 'integration',
      entityId: integration.id,
      message: `Integration ${integration.name} was deleted.`,
      metadata: {
        integration
      }
    }, req);

    return res.json({
      success: true,
      message: 'Integration deleted successfully.',
      integration
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: error.message || 'Could not delete integration.'
    });
  }
});

module.exports = router;