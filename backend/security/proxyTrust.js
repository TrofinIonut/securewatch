'use strict';

const MAX_TRUSTED_PROXY_HOPS = 10;

/**
 * Parse the intentionally narrow trust-proxy configuration supported by
 * SecureWatch. `true` means exactly one trusted proxy hop, never every hop.
 * Invalid values fail closed to `false` in development and are rejected by
 * production configuration validation.
 */
function parseTrustProxySetting(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return false;
  }

  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'false') {
    return false;
  }
  if (normalized === 'true') {
    return 1;
  }

  const hops = Number(normalized);
  if (!Number.isSafeInteger(hops) || hops < 0 || hops > MAX_TRUSTED_PROXY_HOPS) {
    return false;
  }

  return hops === 0 ? false : hops;
}

function isValidTrustProxySetting(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return true;
  }

  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'true' || normalized === 'false') {
    return true;
  }

  const hops = Number(normalized);
  return Number.isSafeInteger(hops) && hops >= 0 && hops <= MAX_TRUSTED_PROXY_HOPS;
}

module.exports = {
  MAX_TRUSTED_PROXY_HOPS,
  parseTrustProxySetting,
  isValidTrustProxySetting
};
