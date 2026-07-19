const express = require('express');

const {
  addAuditEvent,
  listAuditEvents,
  getAuditStats
} = require('../services/auditLogStore');

const router = express.Router();

router.get('/', async (req, res, next) => {
  try {
    const result = await listAuditEvents({
      limit: req.query.limit,
      offset: req.query.offset,
      search: req.query.search,
      type: req.query.type,
      severity: req.query.severity,
      actor: req.query.actor
    });

    res.json({
      success: true,
      ...result
    });
  } catch (error) {
    next(error);
  }
});

router.get('/stats', async (req, res, next) => {
  try {
    const stats = await getAuditStats();

    res.json({
      success: true,
      stats
    });
  } catch (error) {
    next(error);
  }
});

router.post('/manual', async (req, res, next) => {
  try {
    const message = String(req.body?.message || '').trim();

    if (!message) {
      return res.status(400).json({
        success: false,
        message: 'Audit message is required.'
      });
    }

    const event = await addAuditEvent({
      action: 'audit.manual_note',
      type: 'audit',
      severity: req.body?.severity || 'info',
      entityType: 'audit',
      entityId: req.body?.entityId || null,
      message,
      metadata: req.body?.metadata || {}
    }, req);

    return res.json({
      success: true,
      message: 'Manual audit event recorded.',
      event
    });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;