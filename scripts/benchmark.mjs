#!/usr/bin/env node
/**
 * Reproducible performance & O(log N) TreeKEM scaling benchmark for Ridge-Lab/moonmls.
 *
 * Usage:
 *   node scripts/benchmark.mjs [--output <report.json>]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as mls from '../_build/js/release/build/bridge/bridge.js';

function hexSeed(n) {
  return n.toString(16).padStart(64, '0');
}

function measureMs(iterations, fn) {
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) fn(i);
  const totalMs = performance.now() - t0;
  return {
    iterations,
    total_ms: Number(totalMs.toFixed(2)),
    ms_per_op: Number((totalMs / iterations).toFixed(3)),
    ops_per_sec: Number(((iterations * 1000) / totalMs).toFixed(1)),
  };
}

function main() {
  const outIdx = process.argv.indexOf('--output');
  const outPath = outIdx >= 0 ? process.argv[outIdx + 1] : null;

  console.log('=== Ridge-Lab/moonmls Reproducible Benchmark (JS backend, Node.js) ===\n');

  // 1. KeyPackage generation across all 5 supported RFC 9420 ciphersuites.
  const keygen = {};
  for (const [id, name, iters] of [
    [1, 'CS1_X25519_AES128GCM_Ed25519', 20],
    [2, 'CS2_P256_AES128GCM_P256', 5],
    [3, 'CS3_X25519_ChaCha20_Ed25519', 20],
    [4, 'CS4_X448_AES256GCM_Ed448', 5],
    [6, 'CS6_X448_ChaCha20_Ed448', 5],
  ]) {
    keygen[name] = measureMs(iters, (i) => {
      const r = JSON.parse(mls.gen_key_package_json(id, `u${i}`, hexSeed(id * 1000 + i)));
      if (!r.ok) throw new Error(r.error);
    });
    console.log(
      `keygen   ${name.padEnd(32)} ${String(keygen[name].ms_per_op).padStart(8)} ms/op  (${String(keygen[name].ops_per_sec).padStart(7)} ops/s)`
    );
  }

  // 2. TreeKEM Update commit scaling at group sizes N = 2, 8, 32, 64 (CS1).
  console.log('');
  const treekemScaling = {};
  const group = mls.session_create(1, 'bench-scale', 'alice', hexSeed(1));
  let currentSize = 1;
  for (const targetSize of [2, 8, 32, 64]) {
    while (currentSize < targetSize) {
      const kp = JSON.parse(mls.gen_key_package_json(1, `m${currentSize}`, hexSeed(10000 + currentSize)));
      const res = JSON.parse(mls.session_commit_add(group, kp.key_package_hex, hexSeed(20000 + currentSize)));
      if (!res.ok) throw new Error(res.error);
      currentSize++;
    }
    const updateStats = measureMs(5, (i) => {
      const res = JSON.parse(mls.session_commit_update(group, hexSeed(30000 + targetSize * 100 + i)));
      if (!res.ok) throw new Error(res.error);
    });
    const info = JSON.parse(mls.session_inspect(group));
    treekemScaling[`N_${targetSize}`] = {
      members: info.member_count,
      ratchet_tree_bytes: info.ratchet_tree_bytes,
      ...updateStats,
    };
    console.log(
      `TreeKEM Update (N=${String(targetSize).padStart(2)} members)    ${String(updateStats.ms_per_op).padStart(8)} ms/commit  (tree=${info.ratchet_tree_bytes} bytes)`
    );
  }

  // 3. PrivateMessage AEAD encrypt + decrypt throughput (CS1 & CS3, 256-byte payload).
  console.log('');
  const messaging = {};
  const payload = 'A'.repeat(256);
  for (const [id, name] of [
    [1, 'CS1_AES128GCM_256B'],
    [3, 'CS3_ChaCha20Poly1305_256B'],
  ]) {
    const sender = mls.session_create(id, 'bench-msg', 'alice', hexSeed(40000 + id));
    const bobBundleJson = mls.gen_key_package_json(id, 'bob', hexSeed(41000 + id));
    const bobBundle = JSON.parse(bobBundleJson);
    const c1 = JSON.parse(mls.session_commit_add(sender, bobBundle.key_package_hex, hexSeed(42000 + id)));
    const receiver = mls.session_join_welcome(c1.welcome_hex, bobBundleJson);

    const wires = [];
    const encStats = measureMs(200, (i) => {
      const rg = i.toString(16).padStart(8, '0');
      const r = JSON.parse(mls.session_encrypt(sender, payload, 'bench', rg));
      if (!r.ok) throw new Error(r.error);
      wires.push(r.wire_hex);
    });
    const decStats = measureMs(200, (i) => {
      const r = JSON.parse(mls.session_decrypt(receiver, wires[i]));
      if (!r.ok) throw new Error(r.error);
    });
    messaging[name] = { encrypt: encStats, decrypt: decStats, wire_bytes: wires[0].length / 2 };
    console.log(
      `msg-enc  ${name.padEnd(32)} ${String(encStats.ms_per_op).padStart(8)} ms/op  (${String(encStats.ops_per_sec).padStart(7)} ops/s, ${wires[0].length / 2}B wire)`
    );
    console.log(
      `msg-dec  ${name.padEnd(32)} ${String(decStats.ms_per_op).padStart(8)} ms/op  (${String(decStats.ops_per_sec).padStart(7)} ops/s)`
    );
  }

  const report = {
    runtime: {
      node: process.version,
      platform: `${os.platform()}-${os.arch()}`,
      cpu: os.cpus()[0]?.model || 'unknown',
    },
    keygen,
    treekem_update_scaling_cs1: treekemScaling,
    private_message_throughput: messaging,
  };

  if (outPath) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
}

main();
