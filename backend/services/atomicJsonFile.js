'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/**
 * Write JSON through a unique, same-directory temporary file and rename it
 * into place so readers never observe a partially-written JSON document.
 * POSIX systems create the file with owner-only permissions (0600).
 */
async function writeJsonAtomically(filePath, value, options = {}) {
  const targetPath = path.resolve(filePath);
  const directory = path.dirname(targetPath);
  const temporaryPath = path.join(
    directory,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`
  );
  const serialized = JSON.stringify(value, null, options.space === undefined ? 2 : options.space);
  let handle = null;

  await fs.promises.mkdir(directory, {
    recursive: true,
    mode: process.platform === 'win32' ? undefined : 0o700
  });

  try {
    handle = await fs.promises.open(
      temporaryPath,
      'wx',
      process.platform === 'win32' ? undefined : 0o600
    );
    await handle.writeFile(serialized, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;

    await fs.promises.rename(temporaryPath, targetPath);

    if (process.platform !== 'win32') {
      await fs.promises.chmod(targetPath, 0o600);
    }
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => {});
    }

    await fs.promises.unlink(temporaryPath).catch(() => {});
    throw error;
  }
}

/**
 * Synchronous counterpart for stores whose public API is intentionally
 * synchronous (notably authentication). It uses the same exclusive temp-file,
 * fsync, atomic-rename and owner-only permission guarantees.
 */
function writeJsonAtomicallySync(filePath, value, options = {}) {
  const targetPath = path.resolve(filePath);
  const directory = path.dirname(targetPath);
  const temporaryPath = path.join(
    directory,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`
  );
  const serialized = JSON.stringify(value, null, options.space === undefined ? 2 : options.space);
  let fileDescriptor = null;

  fs.mkdirSync(directory, {
    recursive: true,
    mode: process.platform === 'win32' ? undefined : 0o700
  });

  try {
    fileDescriptor = fs.openSync(
      temporaryPath,
      'wx',
      process.platform === 'win32' ? undefined : 0o600
    );
    fs.writeFileSync(fileDescriptor, serialized, 'utf8');
    fs.fsyncSync(fileDescriptor);
    fs.closeSync(fileDescriptor);
    fileDescriptor = null;

    fs.renameSync(temporaryPath, targetPath);

    if (process.platform !== 'win32') {
      fs.chmodSync(targetPath, 0o600);
    }
  } catch (error) {
    if (fileDescriptor !== null) {
      try {
        fs.closeSync(fileDescriptor);
      } catch (closeError) {
        // Preserve the original write/rename error.
      }
    }

    try {
      fs.unlinkSync(temporaryPath);
    } catch (cleanupError) {
      // A temp file may already have been renamed or removed.
    }

    throw error;
  }
}

module.exports = {
  writeJsonAtomically,
  writeJsonAtomicallySync
};
