const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const rootDir = path.join(__dirname, '..');
const isWindows = process.platform === 'win32';

const folders = [
  {
    name: 'backend',
    path: path.join(rootDir, 'backend')
  },
  {
    name: 'frontend',
    path: path.join(rootDir, 'frontend')
  }
];

const envFiles = [
  {
    name: 'backend environment',
    example: path.join(rootDir, 'backend', '.env.example'),
    target: path.join(rootDir, 'backend', '.env')
  },
  {
    name: 'frontend environment',
    example: path.join(rootDir, 'frontend', '.env.example'),
    target: path.join(rootDir, 'frontend', '.env')
  }
];

function printTitle(title) {
  console.log('');
  console.log('============================================================');
  console.log(title);
  console.log('============================================================');
}

function run(command, args, cwd) {
  const result = spawnSync(command, args, {
    cwd,
    stdio: 'inherit',
    shell: false,
    env: process.env
  });

  if (result.error) {
    throw result.error;
  }

  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed in ${cwd}`);
  }
}

function runNpmInstall(cwd) {
  // Use the committed lockfile for deterministic installs. Fall back to
  // npm install only if a lockfile is genuinely absent.
  const commandName = fs.existsSync(path.join(cwd, 'package-lock.json'))
    ? 'npm ci'
    : 'npm install';

  if (isWindows) {
    run('cmd.exe', ['/d', '/s', '/c', commandName], cwd);
    return;
  }

  run('npm', commandName.split(' '), cwd);
}

function ensureFolder(folder) {
  if (!fs.existsSync(folder.path)) {
    throw new Error(`Missing folder for ${folder.name}: ${folder.path}`);
  }

  const packageJson = path.join(folder.path, 'package.json');

  if (!fs.existsSync(packageJson)) {
    throw new Error(`Missing package.json for ${folder.name}: ${packageJson}`);
  }
}

function copyEnvIfMissing(item) {
  if (!fs.existsSync(item.example)) {
    console.log(`Skipped ${item.name}: .env.example not found.`);
    return;
  }

  if (fs.existsSync(item.target)) {
    console.log(`Already exists: ${path.relative(rootDir, item.target)}`);
    return;
  }

  fs.copyFileSync(item.example, item.target);
  console.log(`Created: ${path.relative(rootDir, item.target)}`);
}

function main() {
  try {
    printTitle('SecureWatch setup');

    console.log(`Project root: ${rootDir}`);
    console.log(`Node version: ${process.version}`);

    printTitle('Checking folders');

    folders.forEach(folder => {
      ensureFolder(folder);
      console.log(`OK: ${folder.name}`);
    });

    printTitle('Creating .env files if missing');

    envFiles.forEach(copyEnvIfMissing);

    printTitle('Installing backend dependencies from the lockfile');
    runNpmInstall(path.join(rootDir, 'backend'));

    printTitle('Installing frontend dependencies from the lockfile');
    runNpmInstall(path.join(rootDir, 'frontend'));

    printTitle('Setup complete');

    console.log('Next commands:');
    console.log('');
    console.log('  npm run doctor');
    console.log('  npm run dev');
    console.log('');
    console.log('SecureWatch will start:');
    console.log('');
    console.log('  Backend:  http://localhost:5000');
    console.log('  Frontend: http://localhost:3000');
    console.log('');
  } catch (error) {
    console.error('');
    console.error('Setup failed:');
    console.error(error.message);
    process.exit(1);
  }
}

main();
