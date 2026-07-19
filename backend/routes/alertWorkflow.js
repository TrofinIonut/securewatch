const express = require('express');

const {
  VALID_ALERT_STATUSES,
  getWorkflow,
  getWorkflows,
  updateWorkflow,
  setWorkflowStatus,
  addWorkflowNote,
  getWorkflowStats
} = require('../services/alertWorkflowStore');

const { addAuditEvent } = require('../services/auditLogStore');

const router = express.Router();

function parseIds(value) {
  if (!value) {
    return [];
  }

  if (Array.isArray(value)) {
    return value.map(String).filter(Boolean);
  }

  return String(value)
    .split(',')
    .map(item => item.trim())
    .filter(Boolean);
}

router.get('/statuses', (req, res) => {
  res.json({
    success: true,
    statuses: VALID_ALERT_STATUSES
  });
});

router.get('/stats', async (req, res, next) => {
  try {
    const stats = await getWorkflowStats();

    res.json({
      success: true,
      stats
    });
  } catch (error) {
    next(error);
  }
});

router.get('/alerts', async (req, res, next) => {
  try {
    const ids = parseIds(req.query.ids);
    const workflows = await getWorkflows(ids);

    res.json({
      success: true,
      workflows
    });
  } catch (error) {
    next(error);
  }
});

router.get('/alerts/:alertId', async (req, res, next) => {
  try {
    const workflow = await getWorkflow(req.params.alertId);

    if (!workflow) {
      return res.status(400).json({
        success: false,
        message: 'Alert id is required.'
      });
    }

    return res.json({
      success: true,
      workflow
    });
  } catch (error) {
    return next(error);
  }
});

router.put('/alerts/:alertId', async (req, res, next) => {
  try {
    const workflow = await updateWorkflow(
      req.params.alertId,
      req.body || {},
      req.user
    );

    await addAuditEvent({
      action: 'alert.workflow_updated',
      type: 'alert',
      severity: 'info',
      entityType: 'alert',
      entityId: req.params.alertId,
      message: `Alert workflow updated for ${req.params.alertId}.`,
      metadata: {
        workflow
      }
    }, req);

    res.json({
      success: true,
      message: 'Alert workflow updated successfully.',
      workflow
    });
  } catch (error) {
    next(error);
  }
});

router.put('/alerts/:alertId/status', async (req, res, next) => {
  try {
    const status = String(req.body?.status || '').toLowerCase();
    const note = req.body?.note || '';

    if (!VALID_ALERT_STATUSES.includes(status)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid alert status.',
        allowedStatuses: VALID_ALERT_STATUSES
      });
    }

    const workflow = await setWorkflowStatus(
      req.params.alertId,
      status,
      note,
      req.user
    );

    await addAuditEvent({
      action: 'alert.status_changed',
      type: 'alert',
      severity: status === 'ignored' ? 'warning' : 'success',
      entityType: 'alert',
      entityId: req.params.alertId,
      message: `Alert ${req.params.alertId} marked as ${status}.`,
      metadata: {
        status,
        note,
        workflow
      }
    }, req);

    return res.json({
      success: true,
      message: 'Alert status updated successfully.',
      workflow
    });
  } catch (error) {
    return next(error);
  }
});

router.post('/alerts/:alertId/notes', async (req, res, next) => {
  try {
    const note = req.body?.note || '';

    if (!String(note).trim()) {
      return res.status(400).json({
        success: false,
        message: 'Note text is required.'
      });
    }

    const workflow = await addWorkflowNote(
      req.params.alertId,
      note,
      req.user
    );

    await addAuditEvent({
      action: 'alert.note_added',
      type: 'alert',
      severity: 'info',
      entityType: 'alert',
      entityId: req.params.alertId,
      message: `Analyst note added to alert ${req.params.alertId}.`,
      metadata: {
        note,
        workflow
      }
    }, req);

    return res.json({
      success: true,
      message: 'Analyst note added successfully.',
      workflow
    });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;