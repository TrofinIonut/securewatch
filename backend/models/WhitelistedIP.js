const { createModel } = require('../data/jsonStore');

module.exports = createModel('whitelistedIPs', {
  reason: 'Whitelisted for trusted access',
  addedAt: () => new Date().toISOString()
});