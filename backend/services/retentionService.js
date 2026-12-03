'use strict';

const AttackLog = require('../models/AttackLog');
const Alert = require('../models/Alert');
const AttackSignature = require('../models/AttackSignature');
const auditLogStore = require('./auditLogStore');
const { getPolicySync } = require('./securityPolicyStore');
const { save } = require('../data/jsonStore');
const { logSafeError } = require('../security/safeError');

const DAY_MS = 24 * 60 * 60 * 1000;
const CLEANUP_INTERVAL_MS = DAY_MS;

function getRetentionDays(policy = getPolicySync()) {
  const parsed = Number(policy?.retentionDays);
  if (!Number.isFinite(parsed)) {
    return 30;
  }
  return Math.min(Math.max(Math.trunc(parsed), 1), 365);
}

async function runRetentionCleanup(now = Date.now()) {
  const retentionDays = getRetentionDays();
  const cutoff = new Date(now - retentionDays * DAY_MS).toISOString();

  const [attackLogs, alerts, signatures, auditEvents] = await Promise.all([
    AttackLog.deleteMany({ timestamp: { $lt: cutoff } }),
    Alert.deleteMany({ timestamp: { $lt: cutoff } }),
    AttackSignature.deleteMany({ lastSeen: { $lt: cutoff } }),
    auditLogStore.pruneAuditEvents(cutoff)
  ]);

  save(true);

  return {
    retentionDays,
    cutoff,
    deleted: {
      attackLogs: attackLogs.deletedCount,
      alerts: alerts.deletedCount,
      signatures: signatures.deletedCount,
      auditEvents
    }
  };
}

function startRetentionCleanup() {
  let stopped = false;
  let timer = null;

  const run = async () => {
    if (stopped) {
      return;
    }

    try {
      const result = await runRetentionCleanup();
      const total = Object.values(result.deleted).reduce((sum, count) => sum + Number(count || 0), 0);
      if (total > 0) {
        console.log(`SecureWatch retention cleanup removed ${total} expired record(s).`);
      }
    } catch (error) {
      logSafeError('SecureWatch retention cleanup failed', error);
    }
  };

  run();
  timer = setInterval(run, CLEANUP_INTERVAL_MS);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  return () => {
    stopped = true;
    if (timer) {
      clearInterval(timer);
    }
  };
}

module.exports = {
  DAY_MS,
  getRetentionDays,
  runRetentionCleanup,
  startRetentionCleanup
};
