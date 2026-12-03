const path = require('path');
const { spawn } = require('child_process');

const {
  collectReadiness,
  printReadiness
} = require('./production-check');

const rootDir = path.join(__dirname, '..');
const backendDir = path.join(rootDir, 'backend');

function printTitle(title) {
  console.log('');
  console.log('============================================================');
  console.log(title);
  console.log('============================================================');
}

function startBackendProduction(readiness) {
  const backendEnv = readiness.env || {};
  const port = readiness.port || 5000;
  const productionOrigin = readiness.productionOrigin || `http://localhost:${port}`;

  const child = spawn('node', ['server.js'], {
    cwd: backendDir,
    stdio: 'inherit',
    shell: false,
    env: {
      ...process.env,
      ...backendEnv,
      NODE_ENV: 'production',
      PORT: String(port),
      FRONTEND_ORIGIN: productionOrigin,
      FRONTEND_ORIGIN_PRODUCTION: productionOrigin
    }
  });

  child.on('error', error => {
    console.error('');
    console.error('Failed to start SecureWatch production backend:');
    console.error(error.message);
    process.exit(1);
  });

  child.on('exit', code => {
    if (code !== 0 && code !== null) {
      console.error('');
      console.error(`SecureWatch production backend exited with code ${code}.`);
      process.exit(code);
    }
  });

  process.on('SIGINT', () => {
    child.kill('SIGINT');
  });

  process.on('SIGTERM', () => {
    child.kill('SIGTERM');
  });
}

function main() {
  printTitle('SecureWatch production startup');

  const explicitlyAllowWarnings = process.argv.includes('--allow-warnings');
  const strict = !explicitlyAllowWarnings || process.argv.includes('--strict');
  const readiness = collectReadiness({ strict });

  printReadiness(readiness);

  if (!readiness.ok) {
    console.error('Startup stopped because production readiness checks failed.');
    process.exit(1);
  }

  if (explicitlyAllowWarnings) {
    console.warn('WARNING: Production readiness warnings were explicitly allowed. Keep this run local and do not expose it to the internet.');
  }

  console.log('Starting SecureWatch as one production-style app...');
  console.log('');
  console.log(`Open: http://localhost:${readiness.port}`);
  console.log('');

  startBackendProduction(readiness);
}

main();