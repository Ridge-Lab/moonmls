#!/usr/bin/env node
/**
 * Official IETF RFC 9420 test-vector verification harness for Ridge-Lab/moonmls.
 * Executes mlswg/mls-implementations JSON suites through the compiled MoonBit bridge.
 */
import fs from 'node:fs';
import path from 'node:path';
import * as mls from '../_build/js/release/build/bridge/bridge.js';

const SUPPORTED_SUITES = new Set([1, 2, 3, 4, 6]);
const vectorDir = process.argv[2] || 'D:/Antigravity/_hackathon_research/mls_vectors';
const outPath = process.argv[3] || null;

const SUITES = [
  ['tree-math.json', mls.verify_tree_math, false],
  ['deserialization.json', mls.verify_deserialization, false],
  ['crypto-basics.json', mls.verify_crypto_basics, true],
  ['secret-tree.json', mls.verify_secret_tree, true],
  ['key-schedule.json', mls.verify_key_schedule, true],
  ['psk_secret.json', mls.verify_psk_secret, true],
  ['transcript-hashes.json', mls.verify_transcript_hashes, true],
  ['message-protection.json', mls.verify_message_protection, true],
  ['welcome.json', mls.verify_welcome, true],
  ['tree-operations.json', mls.verify_tree_operations, true],
  ['tree-validation.json', mls.verify_tree_validation, true],
  ['treekem.json', mls.verify_treekem, true],
  ['passive-client-welcome.json', mls.verify_passive_client, true],
  ['passive-client-handling-commit.json', mls.verify_passive_client, true],
];

const report = {
  vector_dir: vectorDir,
  supported_ciphersuites: [...SUPPORTED_SUITES],
  suites: {},
  totals: { passed: 0, failed: 0, skipped_unsupported_suite: 0 },
};

let totalFailed = 0;

for (const [filename, fn, hasSuite] of SUITES) {
  const fullPath = path.join(vectorDir, filename);
  if (!fs.existsSync(fullPath)) {
    console.error(`MISSING: ${fullPath}`);
    totalFailed++;
    continue;
  }
  const vectors = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  const errors = [];
  const t0 = performance.now();

  for (let i = 0; i < vectors.length; i++) {
    const vec = vectors[i];
    if (hasSuite && !SUPPORTED_SUITES.has(vec.cipher_suite)) {
      skipped++;
      continue;
    }
    const res = JSON.parse(fn(JSON.stringify(vec)));
    if (res.ok) {
      passed++;
    } else {
      failed++;
      if (errors.length < 5) {
        errors.push({ index: i, cipher_suite: vec.cipher_suite ?? null, error: res.error });
      }
    }
  }
  const ms = Math.round(performance.now() - t0);
  report.suites[filename] = { passed, failed, skipped, duration_ms: ms, errors };
  report.totals.passed += passed;
  report.totals.failed += failed;
  report.totals.skipped_unsupported_suite += skipped;
  totalFailed += failed;

  const status = failed === 0 ? 'PASS' : 'FAIL';
  console.log(`${status}  ${filename.padEnd(36)} passed=${String(passed).padStart(4)}  failed=${String(failed).padStart(3)}  skipped(CS5/7)=${String(skipped).padStart(3)}  (${ms}ms)`);
  for (const e of errors) {
    console.log(`      [idx=${e.index} CS=${e.cipher_suite}] ${e.error}`);
  }
}

console.log(`\nTOTAL: passed=${report.totals.passed}, failed=${report.totals.failed}, skipped(CS5/7)=${report.totals.skipped_unsupported_suite}`);
if (outPath) {
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
}
if (totalFailed > 0) {
  process.exit(1);
}
