const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const rootDir = path.join(__dirname, '..');
const frontendDir = path.join(rootDir, 'frontend');
const buildDir = path.join(frontendDir, 'build');

const isWindows = process.platform === 'win32';

function printTitle(title) {
  console.log('');
  console.log('============================================================');
  console.log(title);
  console.log('============================================================');
}

function run(command, args, cwd, env = {}) {
  const result = spawnSync(command, args, {
    cwd,
    stdio: 'inherit',
    shell: false,
    env: {
      ...process.env,
      ...env
    }
  });

  if (result.error) {
    throw result.error;
  }

  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed in ${cwd}`);
  }
}

function runNpmScript(scriptName, cwd, env = {}) {
  if (isWindows) {
    run('cmd.exe', ['/d', '/s', '/c', `npm run ${scriptName}`], cwd, env);
    return;
  }

  run('npm', ['run', scriptName], cwd, env);
}

function ensureFrontendExists() {
  if (!fs.existsSync(frontendDir)) {
    throw new Error(`Frontend folder not found: ${frontendDir}`);
  }

  if (!fs.existsSync(path.join(frontendDir, 'package.json'))) {
    throw new Error('frontend/package.json not found.');
  }
}

function main() {
  try {
    printTitle('SecureWatch production build');

    ensureFrontendExists();

    console.log('Building frontend production bundle...');
    console.log(`Frontend folder: ${frontendDir}`);

    runNpmScript('build', frontendDir, {
      CI: 'false',
      BROWSER: 'none',
      DISABLE_ESLINT_PLUGIN: 'true',
      BROWSERSLIST_IGNORE_OLD_DATA: 'true',
      NODE_OPTIONS: '--no-deprecation'
    });

    if (!fs.existsSync(path.join(buildDir, 'index.html'))) {
      throw new Error('Frontend build did not create build/index.html.');
    }

    printTitle('Build complete');

    console.log('Production frontend build created at:');
    console.log('');
    console.log(`  ${buildDir}`);
    console.log('');
    console.log('Next command:');
    console.log('');
    console.log('  npm run start:prod');
    console.log('');
  } catch (error) {
    console.error('');
    console.error('Build failed:');
    console.error(error.message);
    process.exit(1);
  }
}

main();