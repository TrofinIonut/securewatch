'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const rootDir = path.resolve(__dirname, '..');
const sourceRoots = ['backend', 'scripts', 'test', 'frontend/src'];
const files = [];

function walk(directory) {
  if (!fs.existsSync(directory)) {
    return;
  }

  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== 'node_modules' && entry.name !== 'build' && entry.name !== 'dist') {
        walk(fullPath);
      }
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      files.push(fullPath);
    }
  }
}

sourceRoots.forEach(relativeRoot => walk(path.join(rootDir, relativeRoot)));
files.sort();

let failures = 0;
for (const file of files) {
  const result = spawnSync(process.execPath, ['--check', file], {
    encoding: 'utf8',
    windowsHide: true
  });

  if (result.status !== 0) {
    failures += 1;
    process.stderr.write(`FAIL ${path.relative(rootDir, file)}\n`);
    if (result.stderr) {
      process.stderr.write(result.stderr);
    }
    if (result.error) {
      process.stderr.write(`${result.error.message}\n`);
    }
  }
}

if (failures > 0) {
  process.stderr.write(`\n${failures} JavaScript file(s) failed syntax validation.\n`);
  process.exit(1);
}

console.log(`Syntax validation passed for ${files.length} JavaScript file(s).`);
