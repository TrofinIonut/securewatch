'use strict';

/**
 * A token remains valid only while its account exists, is active, and has the
 * same tokenVersion that was embedded when the session was issued.
 * Legacy records/tokens without a version are treated as version 1.
 */
function canAccessRealtimeEvents(user) {
  const role = String(user?.role || '').trim().toLowerCase();
  return Boolean(user && ['admin', 'analyst'].includes(role));
}

function isSessionCurrent(decoded, user) {
  if (!decoded || !decoded.username || !user) {
    return false;
  }

  if (user.isActive === false) {
    return false;
  }

  const tokenVersion = Number(decoded.tokenVersion ?? 1);
  const userVersion = Number(user.tokenVersion ?? 1);

  return Number.isSafeInteger(tokenVersion) &&
    Number.isSafeInteger(userVersion) &&
    tokenVersion > 0 &&
    userVersion > 0 &&
    tokenVersion === userVersion;
}

module.exports = {
  isSessionCurrent,
  canAccessRealtimeEvents
};
