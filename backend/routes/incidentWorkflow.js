const express = require('express');

const {
  VALID_STATUSES,
  getWorkflow,
  getWorkflows,
  updateWorkflow,
  setWorkflowStatus,
  addWorkflowNote,
  getWorkflowStats
} = require('../services/incidentWorkflowStore');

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
    statuses: VALID_STATUSES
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

router.get('/incidents', async (req, res, next) => {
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

router.get('/incidents/:incidentId', async (req, res, next) => {
  try {
    const workflow = await getWorkflow(req.params.incidentId);

    if (!workflow) {
      return res.status(400).json({
        success: false,
        message: 'Incident id is required.'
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

router.put('/incidents/:incidentId', async (req, res, next) => {
  try {
    const workflow = await updateWorkflow(
      req.params.incidentId,
      req.body || {},
      req.user
    );

    await addAuditEvent({
      action: 'incident.workflow_updated',
      type: 'incident',
      severity: 'info',
      entityType: 'incident',
      entityId: req.params.incidentId,
      message: `Incident workflow updated for ${req.params.incidentId}.`,
      metadata: {
        workflow
      }
    }, req);

    res.json({
      success: true,
      message: 'Incident workflow updated successfully.',
      workflow
    });
  } catch (error) {
    next(error);
  }
});

router.put('/incidents/:incidentId/status', async (req, res, next) => {
  try {
    const status = req.body?.status;
    const note = req.body?.note || '';

    if (!VALID_STATUSES.includes(String(status || '').toLowerCase())) {
      return res.status(400).json({
        success: false,
        message: 'Invalid incident status.',
        allowedStatuses: VALID_STATUSES
      });
    }

    const workflow = await setWorkflowStatus(
      req.params.incidentId,
      String(status).toLowerCase(),
      note,
      req.user
    );

    await addAuditEvent({
      action: 'incident.status_changed',
      type: 'incident',
      severity: String(status).toLowerCase() === 'false_positive' ? 'warning' : 'success',
      entityType: 'incident',
      entityId: req.params.incidentId,
      message: `Incident ${req.params.incidentId} marked as ${String(status).toLowerCase()}.`,
      metadata: {
        status: String(status).toLowerCase(),
        note,
        workflow
      }
    }, req);

    return res.json({
      success: true,
      message: 'Incident status updated successfully.',
      workflow
    });
  } catch (error) {
    return next(error);
  }
});

router.post('/incidents/:incidentId/notes', async (req, res, next) => {
  try {
    const note = req.body?.note || '';

    if (!String(note).trim()) {
      return res.status(400).json({
        success: false,
        message: 'Note text is required.'
      });
    }

    const workflow = await addWorkflowNote(
      req.params.incidentId,
      note,
      req.user
    );

    await addAuditEvent({
      action: 'incident.note_added',
      type: 'incident',
      severity: 'info',
      entityType: 'incident',
      entityId: req.params.incidentId,
      message: `Analyst note added to incident ${req.params.incidentId}.`,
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