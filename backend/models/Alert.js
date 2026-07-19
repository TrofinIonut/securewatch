const { createModel } = require('../data/jsonStore');

module.exports = createModel('alerts', {
  type: 'Security Event',
  ip: 'unknown',
  endpoint: '',
  message: '',
  severity: 'medium',

  sent: false,
  deliveryMethod: 'console',
  error: '',

  timestamp: () => new Date().toISOString()
});