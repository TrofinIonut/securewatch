const { createModel } = require('../data/jsonStore');

module.exports = createModel('learningModels', {
  weights: {},
  bias: 0,
  threshold: 0.7,
  trainedAt: () => new Date().toISOString(),
  stats: {}
});