const BlockedIP = require('../models/BlockedIP');
const WhitelistedIP = require('../models/WhitelistedIP');
const { logSafeError } = require('../security/safeError');
const { cleanText } = require('../security/alertSanitizer');

let blockedIPCache = new Set();
let whitelistedIPCache = new Set();

const LOCALHOST_VALUES = [
  '127.0.0.1',
  '::1',
  '::ffff:127.0.0.1',
  'localhost'
];

function normalizeIP(ip) {
  if (!ip) {
    return 'unknown';
  }

  let value = String(ip).trim();
  if (!value) {
    return 'unknown';
  }

  if (value.includes(',')) {
    value = value.split(',')[0].trim();
  }

  if (value.startsWith('::ffff:')) {
    value = value.substring(7);
  }

  if (value === '::1' || value === 'localhost') {
    return '127.0.0.1';
  }

  return require('net').isIP(value) ? value.toLowerCase() : 'unknown';
}

function getSimulatorClientIP(req) {
  if (String(process.env.NODE_ENV || '').toLowerCase() !== 'development') {
    return null;
  }

  const requestPath = String(req?.path || req?.originalUrl || req?.url || '').split('?')[0];
  if (!requestPath.startsWith('/api/test/')) {
    return null;
  }

  const getHeader = name => {
    if (typeof req?.get === 'function') {
      return req.get(name) || '';
    }
    return req?.headers?.[name.toLowerCase()] || '';
  };

  const simulationId = String(getHeader('x-securewatch-simulation') || '');
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(simulationId)) {
    return null;
  }

  const simulatedIP = normalizeIP(getHeader('x-securewatch-simulated-ip'));
  const allowedTestRanges = ['192.0.2.', '198.51.100.', '203.0.113.'];
  const isReservedTestIP = allowedTestRanges.some(prefix => simulatedIP.startsWith(prefix)) &&
    require('net').isIP(simulatedIP) === 4;

  return isReservedTestIP ? simulatedIP : null;
}

function getClientIP(req) {
  if (!req) {
    return 'unknown';
  }

  // The simulator may supply documentation-only source addresses, but only
  // to development-only test endpoints. Production and every other route
  // always use Express's proxy-validated req.ip or the real socket address.
  const simulatedIP = getSimulatorClientIP(req);
  if (simulatedIP) {
    return simulatedIP;
  }

  return normalizeIP(
    req.ip ||
    req.socket?.remoteAddress ||
    req.connection?.remoteAddress ||
    req.connection?.socket?.remoteAddress
  );
}

function shouldAutoWhitelistLocalhost() {
  if (process.env.AUTO_WHITELIST_LOCALHOST === 'false') {
    return false;
  }

  return process.env.NODE_ENV !== 'production';
}

function parseIPList(value) {
  return String(value || '')
    .split(',')
    .map(ip => normalizeIP(ip))
    .filter(ip => ip && ip !== 'unknown');
}

function addEnvironmentWhitelist() {
  parseIPList(process.env.WHITELISTED_IPS).forEach(ip => {
    whitelistedIPCache.add(ip);
  });

  if (shouldAutoWhitelistLocalhost()) {
    LOCALHOST_VALUES.map(normalizeIP).forEach(ip => {
      whitelistedIPCache.add(ip);
    });
  }
}

async function loadBlockedIPs() {
  try {
    const blockedIPs = await BlockedIP.find({ isBlocked: true });

    blockedIPCache = new Set(
      blockedIPs
        .map(doc => normalizeIP(doc.ip))
        .filter(ip => ip && ip !== 'unknown')
    );

    const whitelistedIPs = await WhitelistedIP.find();

    whitelistedIPCache = new Set(
      whitelistedIPs
        .map(doc => normalizeIP(doc.ip))
        .filter(ip => ip && ip !== 'unknown')
    );

    addEnvironmentWhitelist();

    console.log(
      `Loaded ${blockedIPCache.size} blocked IPs and ${whitelistedIPCache.size} whitelisted IPs into cache`
    );
  } catch (error) {
    logSafeError('Error loading IP caches', error);
  }
}

function isWhitelisted(ip) {
  const normalizedIP = normalizeIP(ip);
  return whitelistedIPCache.has(normalizedIP);
}

function isBlocked(ip) {
  const normalizedIP = normalizeIP(ip);
  return blockedIPCache.has(normalizedIP);
}

async function checkBlockedIP(req, res, next) {
  const ip = getClientIP(req);
  req.clientIp = ip;

  if (isWhitelisted(ip)) {
    return next();
  }

  if (isBlocked(ip)) {
    res.setHeader('X-SecureWatch-Detected', 'true');

    return res.status(403).json({
      error: 'Access Denied',
      message: 'Your IP address has been blocked due to suspicious activity.',
      requestId: req.id || null
    });
  }

  return next();
}

async function blockIP(ip, reason = 'Suspicious activity detected') {
  const normalizedIP = normalizeIP(ip);
  const safeReason = cleanText(reason, 500, 'Suspicious activity detected');

  if (!normalizedIP || normalizedIP === 'unknown') {
    console.log('Attempted to block an unknown IP. Skipping.');
    return null;
  }

  if (isWhitelisted(normalizedIP)) {
    console.log(`Attempted to block whitelisted IP: ${normalizedIP}. Skipping.`);
    return null;
  }

  try {
    let blockedIP = await BlockedIP.findOne({ ip: normalizedIP });

    if (blockedIP) {
      blockedIP.isBlocked = true;
      blockedIP.blockCount = Number(blockedIP.blockCount || 0) + 1;
      blockedIP.lastBlockedAt = new Date().toISOString();
      blockedIP.reason = safeReason;
      await blockedIP.save();
    } else {
      blockedIP = new BlockedIP({
        ip: normalizedIP,
        reason: safeReason,
        isBlocked: true,
        blockCount: 1
      });

      await blockedIP.save();
    }

    blockedIPCache.add(normalizedIP);

    console.log(`IP blocked: ${normalizedIP} - Reason: ${safeReason}`);
    return blockedIP;
  } catch (error) {
    logSafeError('Error blocking IP', error);
    throw error;
  }
}

async function unblockIP(ip) {
  const normalizedIP = normalizeIP(ip);

  if (!normalizedIP || normalizedIP === 'unknown') {
    throw new Error('Invalid IP address');
  }

  try {
    const result = await BlockedIP.findOneAndUpdate(
      { ip: normalizedIP },
      {
        isBlocked: false,
        lastBlockedAt: new Date().toISOString()
      },
      { new: true }
    );

    blockedIPCache.delete(normalizedIP);

    console.log(`IP unblocked: ${normalizedIP}`);
    return result;
  } catch (error) {
    logSafeError('Error unblocking IP', error);
    throw error;
  }
}

async function whitelistIP(ip, reason = 'Trusted IP') {
  const normalizedIP = normalizeIP(ip);
  const safeReason = cleanText(reason, 500, 'Trusted IP');

  if (!normalizedIP || normalizedIP === 'unknown') {
    throw new Error('Invalid IP address');
  }

  try {
    let whitelistedIP = await WhitelistedIP.findOne({ ip: normalizedIP });

    if (whitelistedIP) {
      whitelistedIP.reason = safeReason || whitelistedIP.reason;
      await whitelistedIP.save();
    } else {
      whitelistedIP = new WhitelistedIP({
        ip: normalizedIP,
        reason: safeReason
      });

      await whitelistedIP.save();
    }

    whitelistedIPCache.add(normalizedIP);

    console.log(`IP whitelisted: ${normalizedIP} - Reason: ${safeReason}`);
    return whitelistedIP;
  } catch (error) {
    logSafeError('Error whitelisting IP', error);
    throw error;
  }
}

async function unwhitelistIP(ip) {
  const normalizedIP = normalizeIP(ip);

  if (!normalizedIP || normalizedIP === 'unknown') {
    throw new Error('Invalid IP address');
  }

  try {
    const result = await WhitelistedIP.findOneAndDelete({ ip: normalizedIP });

    whitelistedIPCache.delete(normalizedIP);

    if (shouldAutoWhitelistLocalhost() && normalizeIP('127.0.0.1') === normalizedIP) {
      whitelistedIPCache.add(normalizedIP);
    }

    console.log(`IP removed from whitelist: ${normalizedIP}`);
    return result;
  } catch (error) {
    logSafeError('Error removing IP from whitelist', error);
    throw error;
  }
}

function getIPCacheSnapshot() {
  return {
    blocked: Array.from(blockedIPCache),
    whitelisted: Array.from(whitelistedIPCache)
  };
}

module.exports = {
  checkBlockedIP,
  blockIP,
  unblockIP,
  whitelistIP,
  unwhitelistIP,
  isWhitelisted,
  isBlocked,
  loadBlockedIPs,
  normalizeIP,
  getClientIP,
  getSimulatorClientIP,
  getIPCacheSnapshot
};