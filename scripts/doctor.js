const fs = require('fs');
const net = require('net');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  collectReadiness
} = require('./production-check');

const rootDir = path.join(__dirname, '..');
const backendDir = path.join(rootDir, 'backend');
const frontendDir = path.join(rootDir, 'frontend');
const isWindows = process.platform === 'win32';

const checks = [];

function addCheck(name, ok, message, level = 'check') {
  checks.push({
    name,
    ok,
    message,
    level
  });
}

function fileExists(relativePath) {
  return fs.existsSync(path.join(rootDir, relativePath));
}

function readFile(relativePath) {
  const fullPath = path.join(rootDir, relativePath);

  if (!fs.existsSync(fullPath)) {
    return '';
  }

  return fs.readFileSync(fullPath, 'utf8');
}

function readJsonFile(relativePath) {
  try {
    const raw = readFile(relativePath);

    if (!raw) {
      return null;
    }

    return JSON.parse(raw);
  } catch (error) {
    return null;
  }
}

function packageHasDependencies(relativePath) {
  const packageJson = readJsonFile(relativePath);

  if (!packageJson) {
    return false;
  }

  const dependencyCount = Object.keys(packageJson.dependencies || {}).length;
  const devDependencyCount = Object.keys(packageJson.devDependencies || {}).length;
  const optionalDependencyCount = Object.keys(packageJson.optionalDependencies || {}).length;

  return dependencyCount + devDependencyCount + optionalDependencyCount > 0;
}

function parseEnv(raw) {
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

function getMajorVersion(versionText) {
  const match = String(versionText || '').match(/v?(\d+)/);

  if (!match) {
    return 0;
  }

  return Number(match[1]);
}

function getNpmVersion() {
  if (process.env.npm_config_user_agent) {
    const match = process.env.npm_config_user_agent.match(/npm\/([0-9.]+)/);

    if (match) {
      return match[1];
    }
  }

  const command = isWindows ? 'cmd.exe' : 'npm';
  const args = isWindows ? ['/d', '/s', '/c', 'npm --version'] : ['--version'];

  const result = spawnSync(command, args, {
    encoding: 'utf8',
    shell: false
  });

  if (result.status === 0) {
    return String(result.stdout || '').trim();
  }

  return '';
}

function checkNode() {
  const major = getMajorVersion(process.version);

  addCheck(
    'Node.js version',
    major >= 22,
    `Detected ${process.version}. Node.js 22 or newer is required.`
  );
}

function checkNpm() {
  const version = getNpmVersion();
  const major = getMajorVersion(version);

  addCheck(
    'npm available',
    Boolean(version) && major >= 10,
    version
      ? `Detected npm ${version}. npm 10 or newer is required.`
      : 'npm could not be detected.'
  );
}

function checkFolders() {
  addCheck(
    'Backend folder',
    fs.existsSync(backendDir),
    fs.existsSync(backendDir)
      ? 'backend folder exists.'
      : 'backend folder is missing.'
  );

  addCheck(
    'Frontend folder',
    fs.existsSync(frontendDir),
    fs.existsSync(frontendDir)
      ? 'frontend folder exists.'
      : 'frontend folder is missing.'
  );
}

function checkRequiredFiles() {
  const requiredFiles = [
    'package.json',
    'backend/package.json',
    'frontend/package.json',
    'backend/server.js',
    'frontend/src/App.js',
    'scripts/build.js',
    'scripts/start-prod.js',
    'scripts/production-check.js'
  ];

  requiredFiles.forEach(relativePath => {
    addCheck(
      `Required file: ${relativePath}`,
      fileExists(relativePath),
      fileExists(relativePath)
        ? `${relativePath} exists.`
        : `${relativePath} is missing.`
    );
  });
}

function checkRootDependencies() {
  const rootNeedsNodeModules = packageHasDependencies('package.json');
  const rootNodeModulesExists = fs.existsSync(path.join(rootDir, 'node_modules'));

  if (!rootNeedsNodeModules) {
    addCheck(
      'Root dependencies',
      true,
      'Root package has no dependencies, so root node_modules is not required.'
    );
    return;
  }

  addCheck(
    'Root dependencies',
    rootNodeModulesExists,
    rootNodeModulesExists
      ? 'Root node_modules exists.'
      : 'Root node_modules missing. Run npm install.'
  );
}

function checkBackendDependencies() {
  const backendNeedsNodeModules = packageHasDependencies('backend/package.json');
  const backendNodeModulesExists = fs.existsSync(path.join(backendDir, 'node_modules'));

  if (!backendNeedsNodeModules) {
    addCheck(
      'Backend dependencies',
      true,
      'Backend package has no dependencies.'
    );
    return;
  }

  addCheck(
    'Backend dependencies',
    backendNodeModulesExists,
    backendNodeModulesExists
      ? 'Backend node_modules exists.'
      : 'Backend node_modules missing. Run npm run install-all.'
  );
}

function checkFrontendDependencies() {
  const frontendNeedsNodeModules = packageHasDependencies('frontend/package.json');
  const frontendNodeModulesExists = fs.existsSync(path.join(frontendDir, 'node_modules'));

  if (!frontendNeedsNodeModules) {
    addCheck(
      'Frontend dependencies',
      true,
      'Frontend package has no dependencies.'
    );
    return;
  }

  addCheck(
    'Frontend dependencies',
    frontendNodeModulesExists,
    frontendNodeModulesExists
      ? 'Frontend node_modules exists.'
      : 'Frontend node_modules missing. Run npm run install-all.'
  );
}

function checkNodeModules() {
  checkRootDependencies();
  checkBackendDependencies();
  checkFrontendDependencies();
}

function checkEnvFiles() {
  const backendEnvExists = fileExists('backend/.env');
  const frontendEnvExists = fileExists('frontend/.env');

  addCheck(
    'Backend env file',
    backendEnvExists,
    backendEnvExists
      ? 'backend/.env exists.'
      : 'backend/.env is missing. Create it from backend/.env.example.'
  );

  addCheck(
    'Frontend env file',
    frontendEnvExists,
    frontendEnvExists
      ? 'frontend/.env exists.'
      : 'frontend/.env is missing. Create it from .env.example or frontend/.env.example if needed.',
    frontendEnvExists ? 'check' : 'warning'
  );

  const backendEnv = parseEnv(readFile('backend/.env'));

  addCheck(
    'Backend auth secret',
    Boolean(backendEnv.SECUREWATCH_AUTH_SECRET),
    backendEnv.SECUREWATCH_AUTH_SECRET
      ? 'SECUREWATCH_AUTH_SECRET is configured.'
      : 'SECUREWATCH_AUTH_SECRET is missing.'
  );

  addCheck(
    'Admin username',
    Boolean(backendEnv.SECUREWATCH_ADMIN_USERNAME),
    backendEnv.SECUREWATCH_ADMIN_USERNAME
      ? `SECUREWATCH_ADMIN_USERNAME is configured as ${backendEnv.SECUREWATCH_ADMIN_USERNAME}.`
      : 'SECUREWATCH_ADMIN_USERNAME is missing. Backend will fall back to admin.',
    backendEnv.SECUREWATCH_ADMIN_USERNAME ? 'check' : 'warning'
  );

  addCheck(
    'Admin password',
    Boolean(backendEnv.SECUREWATCH_ADMIN_PASSWORD),
    backendEnv.SECUREWATCH_ADMIN_PASSWORD
      ? 'SECUREWATCH_ADMIN_PASSWORD is configured.'
      : 'SECUREWATCH_ADMIN_PASSWORD is missing. Backend will use its local fallback.'
  );

  addCheck(
    'Reset data safety',
    String(backendEnv.ALLOW_RESET_DATA || 'false').toLowerCase() !== 'true',
    String(backendEnv.ALLOW_RESET_DATA || 'false').toLowerCase() === 'true'
      ? 'ALLOW_RESET_DATA=true. Runtime data reset is enabled.'
      : 'Runtime data reset is disabled.',
    String(backendEnv.ALLOW_RESET_DATA || 'false').toLowerCase() === 'true' ? 'warning' : 'check'
  );

  addCheck(
    'CSRF enforcement safety',
    String(backendEnv.CSRF_ENFORCEMENT_DISABLED || 'false').toLowerCase() !== 'true',
    String(backendEnv.CSRF_ENFORCEMENT_DISABLED || 'false').toLowerCase() === 'true'
      ? 'CSRF_ENFORCEMENT_DISABLED=true. CSRF enforcement is disabled.'
      : 'CSRF enforcement is not globally disabled.',
    String(backendEnv.CSRF_ENFORCEMENT_DISABLED || 'false').toLowerCase() === 'true' ? 'warning' : 'check'
  );
}

function checkBuildOutput() {
  const buildExists = fileExists('frontend/build/index.html');

  addCheck(
    'Frontend production build',
    buildExists,
    buildExists
      ? 'frontend/build/index.html exists.'
      : 'frontend build is missing. Run npm run build before npm run start:prod.',
    buildExists ? 'check' : 'warning'
  );
}

function canConnect(port) {
  return new Promise(resolve => {
    const socket = new net.Socket();

    socket.setTimeout(600);

    socket.on('connect', () => {
      socket.destroy();
      resolve(true);
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve(false);
    });

    socket.on('error', () => {
      resolve(false);
    });

    socket.connect(port, '127.0.0.1');
  });
}

async function checkPorts() {
  const backendBusy = await canConnect(5000);
  const frontendBusy = await canConnect(3000);

  addCheck(
    'Backend port 5000',
    !backendBusy,
    backendBusy
      ? 'Port 5000 is already in use. This is okay if SecureWatch backend is already running.'
      : 'Port 5000 is available.',
    backendBusy ? 'warning' : 'check'
  );

  addCheck(
    'Frontend port 3000',
    !frontendBusy,
    frontendBusy
      ? 'Port 3000 is already in use. This is okay if the React development server is already running.'
      : 'Port 3000 is available.',
    frontendBusy ? 'warning' : 'check'
  );
}

function checkProductionReadiness() {
  const readiness = collectReadiness({ strict: false });

  addCheck(
    'Production readiness',
    readiness.ok,
    readiness.ok
      ? 'Production-style startup checks pass.'
      : `Production-style startup checks failed: ${readiness.errors.join('; ')}`
  );

  readiness.warnings.forEach((warning, index) => {
    addCheck(
      `Production warning ${index + 1}`,
      false,
      warning,
      'warning'
    );
  });
}

function printSummary() {
  console.log('');
  console.log('============================================================');
  console.log('SecureWatch doctor');
  console.log('============================================================');
  console.log('');

  checks.forEach(check => {
    const mark = check.ok ? 'OK' : check.level === 'warning' ? 'WARN' : 'FAIL';

    console.log(`[${mark}] ${check.name}`);
    console.log(`     ${check.message}`);
  });

  const failures = checks.filter(check => !check.ok && check.level !== 'warning');
  const warnings = checks.filter(check => !check.ok && check.level === 'warning');

  console.log('');
  console.log('============================================================');

  if (failures.length === 0 && warnings.length === 0) {
    console.log('Everything looks ready.');
  } else if (failures.length === 0) {
    console.log(`${warnings.length} warning(s) found. The app can still run, but review the messages above.`);
  } else {
    console.log(`${failures.length} failure(s) and ${warnings.length} warning(s) found.`);
  }

  console.log('============================================================');
  console.log('');

  if (failures.length > 0) {
    process.exit(1);
  }
}

async function main() {
  try {
    checkNode();
    checkNpm();
    checkFolders();
    checkRequiredFiles();
    checkNodeModules();
    checkEnvFiles();
    checkBuildOutput();
    await checkPorts();
    checkProductionReadiness();
    printSummary();
  } catch (error) {
    console.error('Doctor failed:', error.message);
    process.exit(1);
  }
}

main();