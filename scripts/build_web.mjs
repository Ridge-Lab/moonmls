#!/usr/bin/env node
/**
 * Build the zero-upload Browser Wasm/JS TreeKEM Studio (`web/`).
 * 1. Compiles the MoonBit bridge to `_build/js/release/build/bridge/bridge.js`.
 * 2. Copies it to `web/engine.js`.
 * 3. Copies all required license & third-party notice files into `web/licenses/`
 *    and verifies exact byte-for-byte equality.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const webDir = path.join(repoRoot, 'web');
const webLicensesDir = path.join(webDir, 'licenses');

function sha256(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function main() {
  const skipBuild = process.argv.includes('--skip-moon-build');
  if (!skipBuild) {
    console.log('Building MoonBit bridge (--target js --release)...');
    execFileSync('moon', ['build', '--target', 'js', '--release'], {
      cwd: repoRoot,
      stdio: 'inherit',
      shell: process.platform === 'win32',
    });
  }

  const bridgeSrc = path.join(repoRoot, '_build', 'js', 'release', 'build', 'bridge', 'bridge.js');
  if (!fs.existsSync(bridgeSrc)) {
    throw new Error(`Compiled bridge not found at ${bridgeSrc}`);
  }
  fs.mkdirSync(webDir, { recursive: true });
  const engineDst = path.join(webDir, 'engine.js');
  fs.copyFileSync(bridgeSrc, engineDst);

  // Copy and verify all required license & notice files.
  const requiredNotices = [
    ['LICENSE', 'LICENSE'],
    ['THIRD_PARTY.md', 'THIRD_PARTY.md'],
    ['licenses/moonbit-core-LICENSE', 'moonbit-core-LICENSE'],
    ['licenses/moonbit-core-NOTICE', 'moonbit-core-NOTICE'],
    ['licenses/mooncry-LICENSE', 'mooncry-LICENSE'],
  ];

  fs.mkdirSync(webLicensesDir, { recursive: true });
  for (const [srcRel, dstName] of requiredNotices) {
    const srcPath = path.join(repoRoot, srcRel);
    if (!fs.existsSync(srcPath)) {
      throw new Error(`Required notice file missing in repository: ${srcRel}`);
    }
    const dstPath = path.join(webLicensesDir, dstName);
    fs.copyFileSync(srcPath, dstPath);
    if (sha256(srcPath) !== sha256(dstPath)) {
      throw new Error(`Notice hash mismatch after copy: ${srcRel} -> web/licenses/${dstName}`);
    }
  }

  const engineBytes = fs.statSync(engineDst).size;
  console.log(
    `Web bundle ready: web/engine.js (${(engineBytes / 1024).toFixed(1)} KiB) + ${requiredNotices.length} verified notice files in web/licenses/`
  );
}

main();
