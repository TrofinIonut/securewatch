const { getPolicySync } = require('../services/securityPolicyStore');

function attachSecurityPolicy(req, res, next) {
  const policy = getPolicySync();

  req.securityPolicy = policy;
  res.locals.securityPolicy = policy;

  next();
}

module.exports = attachSecurityPolicy;