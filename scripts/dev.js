const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const rootDir = path.join(__dirname, '..');
const args = process.argv.slice(2);

const isWindows = process.platform === 'win32';

const services = {
  backend: {
    name: 'backend',
    label: 'BACKEND',
    cwd: path.join(rootDir, 'backend'),
    url: 'http://localhost:5000',
    env: {}
  },
  frontend: {
    name: 'frontend',
    label: 'FRONTEND',
    cwd: path.join(rootDir, 'frontend'),
    url: 'http://localhost:3000',
    env: {
      BROWSER: 'none',
      DISABLE_ESLINT_PLUGIN: 'true',
      BROWSERSLIST_IGNORE_OLD_DATA: 'true',
      NODE_OPTIONS: '--no-deprecation'
    }
  }
};

const running = [];

function printTitle(title) {
  console.log('');
  console.log('============================================================');
  console.log(title);
  console.log('============================================================');
}

function fileExists(filePath) {
  return fs.existsSync(filePath);
}

function getSelectedServices() {
  if (args.includes('--backend')) {
    return ['backend'];
  }

  if (args.includes('--frontend')) {
    return ['frontend'];
  }

  return ['backend', 'frontend'];
}

function prefixOutput(label, data) {
  const lines = String(data || '').split(/\r?\n/);

  lines.forEach(line => {
    if (line.trim()) {
      console.log(`[${label}] ${line}`);
    }
  });
}

function getStartCommand() {
  if (isWindows) {
    return {
      command: 'cmd.exe',
      args: ['/d', '/s', '/c', 'npm start']
    };
  }

  return {
    command: 'npm',
    args: ['start']
  };
}

function startService(serviceKey) {
  const service = services[serviceKey];

  if (!service) {
    throw new Error(`Unknown service: ${serviceKey}`);
  }

  if (!fileExists(service.cwd)) {
    throw new Error(`Missing folder for ${service.name}: ${service.cwd}`);
  }

  if (!fileExists(path.join(service.cwd, 'package.json'))) {
    throw new Error(`Missing package.json for ${service.name}`);
  }

  const startCommand = getStartCommand();

  const child = spawn(startCommand.command, startCommand.args, {
    cwd: service.cwd,
    env: {
      ...process.env,
      ...service.env
    },
    shell: false,
    windowsHide: false
  });

  running.push(child);

  child.stdout.on('data', data => {
    prefixOutput(service.label, data);
  });

  child.stderr.on('data', data => {
    prefixOutput(service.label, data);
  });

  child.on('error', error => {
    console.log(`[${service.label}] failed to start: ${error.message}`);
  });

  child.on('exit', code => {
    if (code !== 0 && code !== null) {
      console.log(`[${service.label}] exited with code ${code}`);
    }
  });

  console.log(`Started ${service.name}: ${service.url}`);
}

function shutdown() {
  console.log('');
  console.log('Stopping SecureWatch services...');

  running.forEach(child => {
    try {
      child.kill();
    } catch (error) {
      // Ignore shutdown errors.
    }
  });

  setTimeout(() => {
    process.exit(0);
  }, 800);
}

function main() {
  try {
    printTitle('Starting SecureWatch');

    const selected = getSelectedServices();

    selected.forEach(startService);

    printTitle('Services running');

    selected.forEach(serviceKey => {
      const service = services[serviceKey];
      console.log(`${service.name}: ${service.url}`);
    });

    console.log('');
    console.log('Press CTRL + C to stop all SecureWatch services.');

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  } catch (error) {
    console.error('');
    console.error('Could not start services:');
    console.error(error.message);
    process.exit(1);
  }
}

main();