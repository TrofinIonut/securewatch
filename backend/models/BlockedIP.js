const { createModel } = require('../data/jsonStore');

module.exports = createModel('blockedIPs', {
  reason: 'Suspicious activity detected',
  isBlocked: true,
  blockCount: 1,

  firstBlockedAt: () => new Date().toISOString(),
  lastBlockedAt: () => new Date().toISOString(),

  source: 'automatic',
  lastAttackType: '',
  severity: 'medium',

  notes: ''
});