const { createModel } = require('../data/jsonStore');

module.exports = createModel('attackLogs', {
  requestId: '',
  ip: 'unknown',
  attackType: 'Suspicious Request',
  endpoint: '',
  method: 'GET',
  userAgent: 'Unknown',

  payload: {
    url: '',
    query: {},
    body: {},
    headers: {},
    rawPreview: '',
    normalizedPreview: ''
  },

  severity: 'low',
  signature: '',
  score: 0,

  feedback: null,
  feedbackReason: '',
  feedbackAt: null,

  blocked: false,
  actionTaken: 'allow',

  detectionSources: [],
  attackTypes: [],
  categories: [],

  matchedRules: [],
  behaviorFindings: [],
  evidence: [],

  riskReasons: [],
  mlProbability: 0,
  mlFeatures: {},

  recommendation: '',
  notes: '',

  timestamp: () => new Date().toISOString()
});