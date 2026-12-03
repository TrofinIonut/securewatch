'use strict';

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_MAX_URL_BYTES = 8 * 1024;
const MAX_REQUEST_BODY_BYTES = 1024 * 1024;
const MAX_REQUEST_URL_BYTES = 64 * 1024;

function getPositiveLimit(value, fallback, maximum) {
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0
    ? Math.min(parsed, maximum)
    : fallback;
}

function getRequestLimits(env = process.env) {
  return {
    maxBodyBytes: getPositiveLimit(env.SECUREWATCH_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_BODY_BYTES, MAX_REQUEST_BODY_BYTES),
    maxUrlBytes: getPositiveLimit(env.SECUREWATCH_MAX_REQUEST_URL_BYTES, DEFAULT_MAX_URL_BYTES, MAX_REQUEST_URL_BYTES)
  };
}

function getParsedBodySize(body) {
  if (body === undefined || body === null) {
    return 0;
  }

  if (Buffer.isBuffer(body)) {
    return body.length;
  }

  if (typeof body === 'string') {
    return Buffer.byteLength(body, 'utf8');
  }

  try {
    return Buffer.byteLength(JSON.stringify(body), 'utf8');
  } catch (error) {
    return Number.POSITIVE_INFINITY;
  }
}

function checkRequestSize(req, env = process.env) {
  const limits = getRequestLimits(env);
  const url = String(req.originalUrl || req.url || '');
  const urlBytes = Buffer.byteLength(url, 'utf8');
  const contentLength = Number(req.get?.('content-length') || req.headers?.['content-length'] || 0);
  const parsedBodyBytes = getParsedBodySize(req.body);
  const bodyBytes = Number.isFinite(contentLength) && contentLength > 0
    ? Math.max(contentLength, parsedBodyBytes)
    : parsedBodyBytes;

  if (urlBytes > limits.maxUrlBytes) {
    return {
      allowed: false,
      status: 414,
      reason: 'url_too_large',
      urlBytes,
      bodyBytes,
      limits
    };
  }

  if (bodyBytes > limits.maxBodyBytes) {
    return {
      allowed: false,
      status: 413,
      reason: 'body_too_large',
      urlBytes,
      bodyBytes,
      limits
    };
  }

  return {
    allowed: true,
    urlBytes,
    bodyBytes,
    limits
  };
}

function requestSizeGuard(req, res, next) {
  const result = checkRequestSize(req);
  req.secureWatchRequestSize = result;

  if (result.allowed) {
    return next();
  }

  res.setHeader('X-SecureWatch-Detected', 'true');
  res.setHeader('X-SecureWatch-Action', 'reject_oversized_request');

  return res.status(result.status).json({
    error: result.status === 414 ? 'URI Too Long' : 'Payload Too Large',
    message: result.status === 414
      ? 'The request URL exceeds the configured inspection limit.'
      : 'The request body exceeds the configured inspection limit.',
    requestId: req.id || null,
    limitBytes: result.status === 414
      ? result.limits.maxUrlBytes
      : result.limits.maxBodyBytes
  });
}

function requestSizePreflight(req, res, next) {
  const limits = getRequestLimits();
  const url = String(req.originalUrl || req.url || '');
  const urlBytes = Buffer.byteLength(url, 'utf8');
  const contentLengthHeader = req.headers?.['content-length'];
  const contentLength = contentLengthHeader === undefined
    ? 0
    : Number(contentLengthHeader);

  if (urlBytes > limits.maxUrlBytes) {
    res.setHeader('X-SecureWatch-Detected', 'true');
    return res.status(414).json({
      error: 'URI Too Long',
      message: 'The request URL exceeds the configured inspection limit.',
      requestId: req.id || null,
      limitBytes: limits.maxUrlBytes
    });
  }

  if (Number.isFinite(contentLength) && contentLength > limits.maxBodyBytes) {
    res.setHeader('X-SecureWatch-Detected', 'true');
    return res.status(413).json({
      error: 'Payload Too Large',
      message: 'The request body exceeds the configured inspection limit.',
      requestId: req.id || null,
      limitBytes: limits.maxBodyBytes
    });
  }

  return next();
}

module.exports = {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_MAX_URL_BYTES,
  MAX_REQUEST_BODY_BYTES,
  MAX_REQUEST_URL_BYTES,
  getRequestLimits,
  getParsedBodySize,
  checkRequestSize,
  requestSizeGuard,
  requestSizePreflight
};
