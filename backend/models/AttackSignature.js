const { createModel } = require('../data/jsonStore');

module.exports = createModel('attackSignatures', {
  hash: '',
  attackType: 'Suspicious Request',
  category: '',
  severity: 'low',

  count: 1,
  autoBlock: false,

  firstSeen: () => new Date().toISOString(),
  lastSeen: () => new Date().toISOString(),

  payloadSummary: '',
  matchedRules: [],

  lastScore: 0,
  confidence: 0,

  tags: [],
  notes: ''
});