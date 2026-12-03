const fs = require('fs');
const path = require('path');

const rootDir = path.join(__dirname, '..');
const backendDir = path.join(rootDir, 'backend');
const frontendDir = path.join(rootDir, 'frontend');
const frontendBuildDir = path.join(frontendDir, 'build');
const { getProductionConfigIssues } = require('../backend/config/securityConfig');
const backendEnvPath = path.join(backendDir, '.env');

function printTitle(title) {
  console.log('');
  console.log('============================================================');
  console.log(title);
  console.log('============================================================');
}

function readEnvFile(filePath) {
  if (!fs.existsSync(filePath)) {
    return {};
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const result = {};

  raw.split(/\r?\n/).forEach(line => {
    const trimmed = line.trim();

    if (!trimmed || trimmed.startsWith('#')) {
      return;
    }

    const separatorIndex = trimmed.indexOf('=');

    if (separatorIndex === -1) {
      return;
    }

    const key = trimmed.slice(0, separatorIndex).trim();
    const value = trimmed.slice(separatorIndex + 1).trim();

    result[key] = value;
  });

  return result;
}

function getCombinedEnv() {
  return {
    ...readEnvFile(backendEnvPath),
    ...process.env
  };
}

function fileExists(relativePath) {
  return fs.existsSync(path.join(rootDir, relativePath));
}



function getPort(env) {
  const value = Number(env.PORT || 5000);

  if (!Number.isFinite(value) || value <= 0 || value > 65535) {
    return 5000;
  }

  return value;
}

function getProductionOrigin(env) {
  const port = getPort(env);

  return (
    env.FRONTEND_ORIGIN_PRODUCTION ||
    env.FRONTEND_ORIGIN ||
    `http://localhost:${port}`
  );
}

function collectReadiness({ strict = false } = {}) {
  // start:prod always forces NODE_ENV=production, so readiness must assess
  // the exact security mode the child process will actually use.
  const env = { ...getCombinedEnv(), NODE_ENV: 'production' };
  const errors = [];
  const warnings = [];
  const info = [];

  const requiredFiles = [
    'backend/server.js',
    'backend/package.json',
    'frontend/package.json',
    'package.json',
    'scripts/build.js',
    'scripts/start-prod.js'
  ];

  requiredFiles.forEach(relativePath => {
    if (!fileExists(relativePath)) {
      errors.push(`${relativePath} is missing.`);
    }
  });

  if (!fs.existsSync(backendEnvPath)) {
    errors.push('backend/.env is missing. Create it from backend/.env.example.');
  }

  if (!fs.existsSync(path.join(frontendBuildDir, 'index.html'))) {
    errors.push('frontend/build/index.html is missing. Run npm run build before npm run start:prod.');
  }

  errors.push(...getProductionConfigIssues(env));

  if (!env.SECUREWATCH_ADMIN_USERNAME) {
    warnings.push('SECUREWATCH_ADMIN_USERNAME is missing. The backend will use the default username "admin".');
  }

  if (String(env.NODE_ENV || '').toLowerCase() === 'production' && env.TRUST_PROXY === undefined) {
    warnings.push('TRUST_PROXY is not set. Set TRUST_PROXY=true only when running behind a trusted reverse proxy.');
  }

  if (!env.FRONTEND_ORIGIN_PRODUCTION && !env.FRONTEND_ORIGIN) {
    warnings.push('Frontend origin is not configured. The production starter will use localhost with the backend port.');
  }

  const configuredOrigin = env.FRONTEND_ORIGIN_PRODUCTION || env.FRONTEND_ORIGIN;
  if (configuredOrigin) {
    try {
      const originUrl = new URL(configuredOrigin);
      if (originUrl.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(originUrl.hostname)) {
        warnings.push('The configured public frontend origin uses HTTP instead of HTTPS. Terminate TLS at a trusted reverse proxy before exposing SecureWatch.');
      }
    } catch (error) {
      // The pure production configuration validator reports malformed origins.
    }
  }

  if (String(env.TRUST_PROXY || '').trim().toLowerCase() === 'true') {
    warnings.push('TRUST_PROXY=true trusts exactly one proxy hop. Confirm that the backend is reachable only through that trusted proxy.');
  }

  if (!env.RATE_LIMIT_MAX || Number(env.RATE_LIMIT_MAX) <= 0) {
    warnings.push('RATE_LIMIT_MAX is missing or invalid. Using backend defaults.');
  }

  if (!env.STRICT_RATE_LIMIT_MAX || Number(env.STRICT_RATE_LIMIT_MAX) <= 0) {
    warnings.push('STRICT_RATE_LIMIT_MAX is missing or invalid. Using backend defaults.');
  }

  const configuredBodyLimit = Number(env.SECUREWATCH_MAX_REQUEST_BODY_BYTES || 64 * 1024);
  const configuredUrlLimit = Number(env.SECUREWATCH_MAX_REQUEST_URL_BYTES || 8 * 1024);
  if (!Number.isSafeInteger(configuredBodyLimit) || configuredBodyLimit <= 0) {
    warnings.push('SECUREWATCH_MAX_REQUEST_BODY_BYTES is invalid. The backend will use its bounded default.');
  }
  if (!Number.isSafeInteger(configuredUrlLimit) || configuredUrlLimit <= 0) {
    warnings.push('SECUREWATCH_MAX_REQUEST_URL_BYTES is invalid. The backend will use its bounded default.');
  }

  if (String(env.WHITELISTED_IPS || '').split(',').some(value =>
    ['127.0.0.1', '::1', 'localhost', '::ffff:127.0.0.1'].includes(value.trim().toLowerCase())
  )) {
    warnings.push('WHITELISTED_IPS includes a loopback address. A local reverse proxy may make all clients appear trusted; review this before production.');
  }

  warnings.push('The current backend persists application data in a local JSON file. It is a single-process prototype store, not a transactional or multi-instance production database.');
  warnings.push('Rate-limit, CSRF-token, and behavioural-analysis state is held in process memory and is not shared across multiple backend instances.');
  warnings.push('The browser currently stores its JWT in localStorage. An XSS vulnerability could expose it; keep a strict frontend security posture and consider an HttpOnly Secure SameSite cookie migration before internet-facing production.');

  if (strict && warnings.length > 0) {
    errors.push(...warnings);
    warnings.length = 0;
  }

  info.push(`Project root: ${rootDir}`);
  info.push(`Backend folder: ${backendDir}`);
  info.push(`Frontend build: ${frontendBuildDir}`);
  info.push(`Backend env file: ${backendEnvPath}`);
  info.push(`Production port: ${getPort(env)}`);
  info.push(`Production origin: ${getProductionOrigin(env)}`);
  info.push(`Maximum request body: ${configuredBodyLimit} bytes (hard cap 1048576)`);
  info.push(`Maximum request URL: ${configuredUrlLimit} bytes (hard cap 65536)`);
  info.push(`Strict mode: ${strict ? 'enabled' : 'disabled'}`);

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    info,
    env,
    port: getPort(env),
    productionOrigin: getProductionOrigin(env),
    frontendBuildDir
  };
}

function printReadiness(result) {
  printTitle('SecureWatch production readiness check');

  result.info.forEach(item => {
    console.log(`INFO: ${item}`);
  });

  if (result.warnings.length > 0) {
    console.log('');
    console.log('Warnings:');

    result.warnings.forEach(warning => {
      console.log(`  - ${warning}`);
    });
  }

  if (result.errors.length > 0) {
    console.log('');
    console.log('Errors:');

    result.errors.forEach(error => {
      console.log(`  - ${error}`);
    });
  }

  console.log('');
  console.log('============================================================');

  if (result.ok) {
    console.log(result.warnings.length > 0
      ? 'Readiness check passed with warnings.'
      : 'Readiness check passed.');
  } else {
    console.log('Readiness check failed.');
  }

  console.log('============================================================');
  console.log('');
}

function main() {
  const strict = process.argv.includes('--strict');
  const result = collectReadiness({ strict });

  printReadiness(result);

  if (!result.ok) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  collectReadiness,
  printReadiness,
  readEnvFile,
};