const fs = require('fs');
const path = require('path');

const rootDir = path.join(__dirname, '..');
const backendDir = path.join(rootDir, 'backend');
const frontendDir = path.join(rootDir, 'frontend');
const frontendBuildDir = path.join(frontendDir, 'build');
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

function isPlaceholderSecret(value) {
  if (!value) {
    return true;
  }

  const text = String(value).trim();
  const normalized = text.toLowerCase();

  return (
    text.length < 32 ||
    normalized.includes('change-this') ||
    normalized.includes('changethis') ||
    normalized.includes('placeholder') ||
    normalized.includes('development-secret')
  );
}

function isDefaultAdminPassword(value) {
  return String(value || 'admin123') === 'admin123';
}

function isTrue(value) {
  return String(value || '').toLowerCase() === 'true';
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
  const env = getCombinedEnv();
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

  if (isPlaceholderSecret(env.SECUREWATCH_AUTH_SECRET)) {
    errors.push('SECUREWATCH_AUTH_SECRET is missing, too short, or still uses a placeholder value.');
  }

  if (!env.SECUREWATCH_ADMIN_USERNAME) {
    warnings.push('SECUREWATCH_ADMIN_USERNAME is missing. The backend will fall back to admin.');
  }

  if (isDefaultAdminPassword(env.SECUREWATCH_ADMIN_PASSWORD)) {
    const message = 'Default local administrator password is still active. Change SECUREWATCH_ADMIN_PASSWORD before real deployment.';

    if (strict) {
      errors.push(message);
    } else {
      warnings.push(message);
    }
  }

  if (isTrue(env.ALLOW_RESET_DATA)) {
    const message = 'ALLOW_RESET_DATA=true allows runtime data reset. Keep this false outside controlled local testing.';

    if (strict) {
      errors.push(message);
    } else {
      warnings.push(message);
    }
  }

  if (isTrue(env.CSRF_ENFORCEMENT_DISABLED)) {
    const message = 'CSRF_ENFORCEMENT_DISABLED=true disables CSRF enforcement. Keep this false outside controlled local testing.';

    if (strict) {
      errors.push(message);
    } else {
      warnings.push(message);
    }
  }

  if (String(env.NODE_ENV || '').toLowerCase() === 'production' && env.TRUST_PROXY === undefined) {
    warnings.push('TRUST_PROXY is not set. Set TRUST_PROXY=true only when running behind a trusted reverse proxy.');
  }

  if (!env.FRONTEND_ORIGIN_PRODUCTION && !env.FRONTEND_ORIGIN) {
    warnings.push('Frontend origin is not configured. The production starter will use localhost with the backend port.');
  }

  if (!env.RATE_LIMIT_MAX || Number(env.RATE_LIMIT_MAX) <= 0) {
    warnings.push('RATE_LIMIT_MAX is missing or invalid. Using backend defaults.');
  }

  if (!env.STRICT_RATE_LIMIT_MAX || Number(env.STRICT_RATE_LIMIT_MAX) <= 0) {
    warnings.push('STRICT_RATE_LIMIT_MAX is missing or invalid. Using backend defaults.');
  }

  if (!env.JSON_BODY_LIMIT) {
    warnings.push('JSON_BODY_LIMIT is missing. Using backend defaults.');
  }

  if (!env.WHITELISTED_IPS) {
    warnings.push('WHITELISTED_IPS is missing. Localhost may not be treated as trusted.');
  }

  info.push(`Project root: ${rootDir}`);
  info.push(`Backend folder: ${backendDir}`);
  info.push(`Frontend build: ${frontendBuildDir}`);
  info.push(`Backend env file: ${backendEnvPath}`);
  info.push(`Production port: ${getPort(env)}`);
  info.push(`Production origin: ${getProductionOrigin(env)}`);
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
  isPlaceholderSecret
};