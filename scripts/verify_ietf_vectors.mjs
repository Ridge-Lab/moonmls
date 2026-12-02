#!/usr/bin/env node
/**
 * Official IETF RFC 9420 test-vector verification harness for Ridge-Lab/moonmls.
 * Executes all 16 mlswg/mls-implementations JSON suites through the compiled MoonBit bridge.
 *
 * Usage:
 *   node scripts/verify_ietf_vectors.mjs [--dir <path>] [--fetch] [--treekem-suites 1,3] [--output <report.json>]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as mls from '../_build/js/release/build/bridge/bridge.js';

const PINNED_COMMIT = '66e31c515528f7e69c4ad440fcedb733f4b0bf33';
const RAW_BASE = `https://raw.githubusercontent.com/mlswg/mls-implementations/${PINNED_COMMIT}/test-vectors`;
const SUPPORTED_SUITES = new Set([1, 2, 3, 4, 6]);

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
  ['messages.json', mls.verify_messages, false],
  ['passive-client-welcome.json', mls.verify_passive_client, true],
  ['passive-client-handling-commit.json', mls.verify_passive_client, true],
  ['passive-client-random.json', mls.verify_passive_client, true],
];

function parseArgs(argv) {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(__dirname, '..');
  const opts = {
    dir: path.join(repoRoot, 'work', 'ietf-vectors'),
    fetch: false,
    output: null,
    treekemSuites: new Set([1, 2, 3, 4, 6]),
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dir' && argv[i + 1]) {
      opts.dir = path.resolve(argv[++i]);
    } else if (a === '--fetch') {
      opts.fetch = true;
    } else if (a === '--output' && argv[i + 1]) {
      opts.output = path.resolve(argv[++i]);
    } else if (a === '--treekem-suites' && argv[i + 1]) {
      opts.treekemSuites = new Set(
        argv[++i].split(',').map((x) => Number.parseInt(x.trim(), 10)).filter((n) => SUPPORTED_SUITES.has(n))
      );
    } else if (a === '--profile' && argv[i + 1]) {
      const p = argv[++i];
      if (p === 'quick') {
        opts.treekemSuites = new Set([1, 3]);
      }
    } else if (!a.startsWith('-') && i === 0) {
      opts.dir = path.resolve(a);
    } else if (!a.startsWith('-') && i === 1) {
      opts.output = path.resolve(a);
    }
  }
  return opts;
}

async function ensureVectors(dir, allowFetch) {
  fs.mkdirSync(dir, { recursive: true });
  for (const [filename] of SUITES) {
    const fullPath = path.join(dir, filename);
    if (fs.existsSync(fullPath)) continue;
    if (!allowFetch) {
      throw new Error(`Missing IETF vector file: ${fullPath} (pass --fetch or --dir <cache>)`);
    }
    const url = `${RAW_BASE}/${filename}`;
    console.log(`Fetching ${filename} @ ${PINNED_COMMIT.slice(0, 10)}...`);
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
    }
    const text = await res.text();
    fs.writeFileSync(fullPath, text, 'utf8');
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  await ensureVectors(opts.dir, opts.fetch);

  const report = {
    pinned_upstream_commit: PINNED_COMMIT,
    vector_dir: opts.dir,
    supported_ciphersuites: [...SUPPORTED_SUITES],
    treekem_ciphersuites: [...opts.treekemSuites],
    suite_files_verified: 0,
    suite_files_total: SUITES.length,
    suites: {},
    totals: { passed: 0, failed: 0, skipped_unsupported_suite: 0, skipped_profile: 0, duration_ms: 0 },
  };

  let totalFailed = 0;
  const globalT0 = performance.now();

  for (const [filename, fn, hasSuite] of SUITES) {
    const fullPath = path.join(opts.dir, filename);
    const vectors = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
    let passed = 0;
    let failed = 0;
    let skippedUnsupported = 0;
    let skippedProfile = 0;
    const errors = [];
    const t0 = performance.now();

    for (let i = 0; i < vectors.length; i++) {
      const vec = vectors[i];
      if (hasSuite && !SUPPORTED_SUITES.has(vec.cipher_suite)) {
        skippedUnsupported++;
        continue;
      }
      if (filename === 'treekem.json' && !opts.treekemSuites.has(vec.cipher_suite)) {
        skippedProfile++;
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
    report.suites[filename] = {
      passed,
      failed,
      skipped_unsupported_suite: skippedUnsupported,
      skipped_profile: skippedProfile,
      duration_ms: ms,
      errors,
    };
    report.totals.passed += passed;
    report.totals.failed += failed;
    report.totals.skipped_unsupported_suite += skippedUnsupported;
    report.totals.skipped_profile += skippedProfile;
    if (failed === 0 && passed > 0) {
      report.suite_files_verified++;
    }
    totalFailed += failed;

    const status = failed === 0 ? 'PASS' : 'FAIL';
    const extraSkip = skippedProfile > 0 ? `  skipped(profile)=${skippedProfile}` : '';
    console.log(
      `${status}  ${filename.padEnd(36)} passed=${String(passed).padStart(4)}  failed=${String(failed).padStart(3)}  skipped(CS5/7)=${String(skippedUnsupported).padStart(3)}${extraSkip}  (${ms}ms)`
    );
    for (const e of errors) {
      console.log(`      [idx=${e.index} CS=${e.cipher_suite}] ${e.error}`);
    }
  }

  report.totals.duration_ms = Math.round(performance.now() - globalT0);
  console.log(
    `\nSUITES: ${report.suite_files_verified}/${report.suite_files_total} | VECTORS: passed=${report.totals.passed}, failed=${report.totals.failed}, skipped(CS5/7)=${report.totals.skipped_unsupported_suite} (${report.totals.duration_ms}ms)`
  );

  if (opts.output) {
    fs.mkdirSync(path.dirname(opts.output), { recursive: true });
    fs.writeFileSync(opts.output, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (totalFailed > 0 || report.suite_files_verified !== SUITES.length) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
