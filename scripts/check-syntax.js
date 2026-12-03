'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const rootDir = path.resolve(__dirname, '..');
const nodeSourceRoots = ['backend', 'scripts', 'test'];
const frontendSourceRoot = path.join(rootDir, 'frontend', 'src');
const nodeFiles = [];
const frontendFiles = [];

function collectJavaScriptFiles(directory, target) {
  if (!fs.existsSync(directory)) {
    return;
  }

  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);

    if (entry.isDirectory()) {
      if (!['node_modules', 'build', 'dist', 'coverage'].includes(entry.name)) {
        collectJavaScriptFiles(fullPath, target);
      }
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      target.push(fullPath);
    }
  }
}

nodeSourceRoots.forEach(relativeRoot => {
  collectJavaScriptFiles(path.join(rootDir, relativeRoot), nodeFiles);
});
collectJavaScriptFiles(frontendSourceRoot, frontendFiles);

nodeFiles.sort();
frontendFiles.sort();

let failures = 0;

// Node's own parser validates backend, scripts, and test files.
for (const file of nodeFiles) {
  const result = spawnSync(process.execPath, ['--check', file], {
    encoding: 'utf8',
    windowsHide: true
  });

  if (result.status !== 0) {
    failures += 1;
    process.stderr.write('FAIL ' + path.relative(rootDir, file) + '\n');

    if (result.stderr) {
      process.stderr.write(result.stderr);
    }
    if (result.error) {
      process.stderr.write(result.error.message + '\n');
    }
  }
}

// React source contains JSX, which Node --check does not parse.
// Use the Babel parser supplied by the frontend's React toolchain.
let babelParser;
try {
  const parserPath = require.resolve('@babel/parser', {
    paths: [path.join(rootDir, 'frontend')]
  });
  babelParser = require(parserPath);
} catch (error) {
  process.stderr.write(
    'FAIL frontend JSX validation: @babel/parser could not be loaded from frontend dependencies.\n'
  );
  process.stderr.write(error.message + '\n');
  process.exit(1);
}

for (const file of frontendFiles) {
  try {
    babelParser.parse(fs.readFileSync(file, 'utf8'), {
      sourceType: 'unambiguous',
      sourceFilename: file,
      plugins: ['jsx']
    });
  } catch (error) {
    failures += 1;
    process.stderr.write(
      'FAIL ' + path.relative(rootDir, file) + ': ' + error.message + '\n'
    );
  }
}

if (failures > 0) {
  process.stderr.write('\\nSyntax validation failed for ' + failures + ' file(s).\\n');
  process.exit(1);
}

console.log(
  'Syntax validation passed: ' +
    nodeFiles.length +
    ' backend/script/test JavaScript file(s) with Node and ' +
    frontendFiles.length +
    ' frontend JavaScript/JSX file(s) with Babel.\\n'
);
