'use strict';

function safeIdentifier(value, fallback = '') {
  const normalized = String(value || '').trim();
  return /^[A-Za-z0-9_.-]{1,48}$/.test(normalized) ? normalized : fallback;
}

/**
 * Log error metadata without messages, stacks, request bodies, headers, URLs,
 * database connection strings, or other attacker-controlled content.
 */
function logSafeError(context, error, requestId = null) {
  const errorName = safeIdentifier(error?.name, 'Error');
  const errorCode = safeIdentifier(error?.code, '');
  const errorType = safeIdentifier(error?.type, '');
  const safeRequestId = safeIdentifier(requestId, 'unknown');
  const metadata = [
    `error=${errorName}`,
    errorCode ? `code=${errorCode}` : '',
    errorType ? `type=${errorType}` : '',
    `requestId=${safeRequestId}`
  ].filter(Boolean).join(' ');

  console.error(`${String(context || 'SecureWatch error')} ${metadata}`);
}

function getSafeHttpError(error) {
  const candidateStatus = Number(error?.status || error?.statusCode);
  const allowedStatuses = new Set([400, 413, 414, 415, 422]);
  const status = allowedStatuses.has(candidateStatus) ? candidateStatus : 500;
  const messages = {
    400: 'The request could not be parsed.',
    413: 'The request body exceeds the allowed size.',
    414: 'The request URL exceeds the allowed size.',
    415: 'The request content type is not supported.',
    422: 'The request could not be processed.',
    500: 'The request could not be completed.'
  };

  return {
    status,
    error: status === 500 ? 'Internal server error' : 'Invalid request',
    message: messages[status]
  };
}

module.exports = {
  safeIdentifier,
  logSafeError,
  getSafeHttpError
};
