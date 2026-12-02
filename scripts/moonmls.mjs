#!/usr/bin/env node
/**
 * Command-line interface for Ridge-Lab/moonmls (RFC 9420 MLS).
 *
 * Subcommands:
 *   keygen  --identity <name> [--suite 1|2|3|4|6] [--seed <hex>]
 *   demo    [--suite 1|2|3|4|6] [--group <name>]
 *   inspect <mls_message_hex>
 */
import crypto from 'node:crypto';
import * as mls from '../_build/js/release/build/bridge/bridge.js';

const SUITE_NAMES = {
  1: 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519',
  2: 'MLS_128_DHKEMP256_AES128GCM_SHA256_P256',
  3: 'MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519',
  4: 'MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448',
  6: 'MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448',
};

function usage() {
  console.log(`moonmls CLI — Pure MoonBit RFC 9420 MLS Engine

Usage:
  node scripts/moonmls.mjs keygen --identity <name> [--suite 1|2|3|4|6] [--seed <hex>]
  node scripts/moonmls.mjs demo [--suite 1|2|3|4|6] [--group <id>]
  node scripts/moonmls.mjs inspect <mls_message_hex>
`);
}

function getFlag(args, name, fallback) {
  const idx = args.indexOf(name);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

function randHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function cmdKeygen(args) {
  const identity = getFlag(args, '--identity', 'alice');
  const suite = Number.parseInt(getFlag(args, '--suite', '1'), 10);
  const seed = getFlag(args, '--seed', randHex(32));
  const res = JSON.parse(mls.gen_key_package_json(suite, identity, seed));
  if (!res.ok) {
    console.error(`Error: ${res.error}`);
    process.exit(1);
  }
  console.log(JSON.stringify({
    cipher_suite: suite,
    cipher_suite_name: SUITE_NAMES[suite] || 'unknown',
    identity: res.identity,
    key_package_ref_hex: res.key_package_ref_hex,
    key_package_bytes: res.key_package_hex.length / 2,
    key_package_hex: res.key_package_hex,
  }, null, 2));
}

function cmdDemo(args) {
  const suite = Number.parseInt(getFlag(args, '--suite', '1'), 10);
  const groupId = getFlag(args, '--group', 'moonmls-cli-demo');
  if (!SUITE_NAMES[suite]) {
    console.error(`Unsupported cipher suite ${suite}. Supported: 1, 2, 3, 4, 6.`);
    process.exit(1);
  }
  console.log(`=== Ridge-Lab/moonmls RFC 9420 Demo ===`);
  console.log(`CipherSuite : 0x000${suite} (${SUITE_NAMES[suite]})`);
  console.log(`Group ID    : ${groupId}\n`);

  const alice = mls.session_create(suite, groupId, 'alice', '11'.repeat(32));
  const bobBundleJson = mls.gen_key_package_json(suite, 'bob', '22'.repeat(32));
  const bobBundle = JSON.parse(bobBundleJson);
  const c1 = JSON.parse(mls.session_commit_add(alice, bobBundle.key_package_hex, '33'.repeat(32)));
  const bob = mls.session_join_welcome(c1.welcome_hex, bobBundleJson);
  console.log(`[Epoch ${c1.epoch}] Alice added Bob via Welcome (${c1.welcome_hex.length / 2} bytes)`);
  console.log(`          epoch_authenticator = ${c1.epoch_authenticator.slice(0, 32)}...`);

  const enc = JSON.parse(mls.session_encrypt(alice, 'Hello Bob over RFC 9420 PrivateMessage!', 'chat-v1', 'aabbccdd'));
  const dec = JSON.parse(mls.session_decrypt(bob, enc.wire_hex));
  console.log(`[E2EE   ] Alice -> Bob (${enc.wire_bytes} bytes wire) decrypted="${dec.plaintext}" (gen=${dec.generation})`);

  const c2 = JSON.parse(mls.session_commit_update(bob, '44'.repeat(32)));
  const p2 = JSON.parse(mls.session_process_commit(alice, c2.commit_hex));
  console.log(`[Epoch ${p2.epoch}] Bob performed PCS TreeKEM Update (${c2.commit_hex.length / 2} bytes commit)`);
  console.log(`          epoch_authenticator = ${p2.epoch_authenticator.slice(0, 32)}...`);

  const ext = mls.session_join_external(c2.group_info_hex, 'carol', '55'.repeat(32));
  const carol = ext._0;
  const extCommitHex = ext._1;
  JSON.parse(mls.session_process_commit(alice, extCommitHex));
  JSON.parse(mls.session_process_commit(bob, extCommitHex));
  const carolState = JSON.parse(mls.session_inspect(carol));
  console.log(`[Epoch ${carolState.epoch}] Carol joined via RFC 9420 External Commit (${extCommitHex.length / 2} bytes)`);
  console.log(`          members=${carolState.member_count}, tree_hash=${carolState.tree_hash.slice(0, 32)}...`);

  const expA = JSON.parse(mls.session_export_secret(alice, 'demo-exporter', 'v1', 32));
  const expC = JSON.parse(mls.session_export_secret(carol, 'demo-exporter', 'v1', 32));
  if (expA.secret_hex !== expC.secret_hex) {
    throw new Error('MLS-Exporter mismatch between Alice and Carol!');
  }
  console.log(`[Export ] Alice & Carol derived identical MLS-Exporter: ${expA.secret_hex.slice(0, 32)}...`);
}

function cmdInspect(args) {
  const hex = args[0];
  if (!hex) {
    console.error('Usage: node scripts/moonmls.mjs inspect <mls_message_hex>');
    process.exit(1);
  }
  const res = JSON.parse(mls.inspect_mls_message(hex.trim()));
  console.log(JSON.stringify(res, null, 2));
  if (!res.ok) process.exit(1);
}

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === '--help' || cmd === '-h') {
  usage();
} else if (cmd === 'keygen') {
  cmdKeygen(rest);
} else if (cmd === 'demo') {
  cmdDemo(rest);
} else if (cmd === 'inspect') {
  cmdInspect(rest);
} else {
  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(1);
}
