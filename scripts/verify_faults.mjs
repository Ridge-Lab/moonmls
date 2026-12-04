#!/usr/bin/env node
/**
 * Independent adversarial fault-injection test suite for Ridge-Lab/moonmls.
 * Verifies that every injected protocol/cryptographic/wire fault is strictly rejected
 * while valid baseline operations succeed cleanly.
 */
import fs from 'node:fs';
import path from 'node:path';
import * as mls from '../_build/js/release/build/bridge/bridge.js';

function flipHexByte(hex, byteOffsetFromStart) {
  const buf = Buffer.from(hex, 'hex');
  const idx = byteOffsetFromStart < 0 ? buf.length + byteOffsetFromStart : byteOffsetFromStart;
  buf[idx] ^= 0xff;
  return buf.toString('hex');
}

function main() {
  const outIdx = process.argv.indexOf('--output');
  const outPath = outIdx >= 0 ? process.argv[outIdx + 1] : null;

  const cases = [];
  function check(name, fn) {
    const t0 = performance.now();
    try {
      const detail = fn();
      cases.push({ name, passed: true, detail, duration_ms: Math.round(performance.now() - t0) });
      console.log(`PASS  ${name.padEnd(54)} ${detail}`);
    } catch (err) {
      cases.push({ name, passed: false, error: String(err), duration_ms: Math.round(performance.now() - t0) });
      console.log(`FAIL  ${name.padEnd(54)} ${err}`);
    }
  }

  const suite = 1;
  const alice = mls.session_create(suite, 'fault-room', 'alice', '10'.repeat(32));
  const bobBundleJson = mls.gen_key_package_json(suite, 'bob', '20'.repeat(32));
  const bobBundle = JSON.parse(bobBundleJson);
  const c1 = JSON.parse(mls.session_commit_add(alice, bobBundle.key_package_hex, '30'.repeat(32)));
  const bob = mls.session_join_welcome(c1.welcome_hex, bobBundleJson);
  const attackerClone = mls.session_join_welcome(c1.welcome_hex, bobBundleJson);

  check('baseline: valid Welcome + PrivateMessage decrypt', () => {
    const enc = JSON.parse(mls.session_encrypt(alice, 'baseline-ok', 'aad-1', '01020304'));
    const dec = JSON.parse(mls.session_decrypt(bob, enc.wire_hex));
    if (!dec.ok || dec.plaintext !== 'baseline-ok') throw new Error(`unexpected: ${JSON.stringify(dec)}`);
    return `gen=${dec.generation} bytes=${enc.wire_bytes}`;
  });

  check('fault-01: tampered PrivateMessage ciphertext rejected', () => {
    const enc = JSON.parse(mls.session_encrypt(alice, 'secret-1', 'aad', '05060708'));
    const bad = flipHexByte(enc.wire_hex, -1);
    const dec = JSON.parse(mls.session_decrypt(bob, bad));
    if (dec.ok) throw new Error('accepted tampered ciphertext!');
    return `rejected (${dec.error})`;
  });

  check('fault-02: tampered encrypted_sender_data rejected', () => {
    const enc = JSON.parse(mls.session_encrypt(alice, 'secret-2', 'aad', '090a0b0c'));
    // Flip inside encrypted_sender_data (mid-header after version+wire+gid+epoch+ct+aad).
    const bad = flipHexByte(enc.wire_hex, 32);
    const dec = JSON.parse(mls.session_decrypt(bob, bad));
    if (dec.ok) throw new Error('accepted tampered sender_data!');
    return `rejected (${dec.error})`;
  });

  check('fault-03: replayed PrivateMessage generation rejected', () => {
    const enc = JSON.parse(mls.session_encrypt(alice, 'once-only', 'aad', '11121314'));
    const first = JSON.parse(mls.session_decrypt(bob, enc.wire_hex));
    if (!first.ok) throw new Error('first decrypt failed');
    const second = JSON.parse(mls.session_decrypt(bob, enc.wire_hex));
    if (second.ok) throw new Error('accepted replayed message!');
    return `rejected (${second.error})`;
  });

  check('fault-04: tampered Commit confirmation_tag rejected & atomic', () => {
    const c2 = JSON.parse(mls.session_commit_update(alice, '40'.repeat(32)));
    const before = JSON.parse(mls.session_inspect(bob));
    const badCommit = flipHexByte(c2.commit_hex, -5);
    const res = JSON.parse(mls.session_process_commit(bob, badCommit));
    if (res.ok) throw new Error('accepted tampered commit!');
    const after = JSON.parse(mls.session_inspect(bob));
    if (after.epoch !== before.epoch || after.epoch_authenticator !== before.epoch_authenticator) {
      throw new Error('failed commit mutated group state!');
    }
    const real = JSON.parse(mls.session_process_commit(bob, c2.commit_hex));
    if (!real.ok) throw new Error(`valid commit failed after rejection: ${real.error}`);
    return `rejected & state preserved at epoch ${before.epoch} -> valid commit -> epoch ${real.epoch}`;
  });

  check('fault-05: compromised epoch-1 clone blocked after PCS Update', () => {
    const enc = JSON.parse(mls.session_encrypt(alice, 'post-pcs-secret', 'aad', '21222324'));
    const bobDec = JSON.parse(mls.session_decrypt(bob, enc.wire_hex));
    if (!bobDec.ok || bobDec.plaintext !== 'post-pcs-secret') throw new Error('bob failed to read post-PCS msg');
    const atkDec = JSON.parse(mls.session_decrypt(attackerClone, enc.wire_hex));
    if (atkDec.ok) throw new Error('compromised epoch-1 clone decrypted epoch-2 message!');
    return `rejected (${atkDec.error})`;
  });

  check('fault-06: non-minimal QUIC varint rejected (RFC 9420 §2.1.2)', () => {
    // 0x40 0x05 encodes length 5 in 2 bytes instead of minimal 1 byte 0x05.
    const res = JSON.parse(mls.verify_deserialization(JSON.stringify({ vlbytes_header: '4005', length: 5 })));
    if (res.ok) throw new Error('accepted non-minimal varint!');
    return `rejected (${res.error})`;
  });

  check('fault-07: 8-byte QUIC varint prefix 0b11 rejected (RFC 9420 §2.1.2)', () => {
    const res = JSON.parse(mls.verify_deserialization(JSON.stringify({ vlbytes_header: 'c000000000000001', length: 1 })));
    if (res.ok) throw new Error('accepted 8-byte varint!');
    return `rejected (${res.error})`;
  });

  check('fault-08: truncated MLSMessage wire bytes rejected', () => {
    const res = JSON.parse(mls.inspect_mls_message(c1.commit_hex.slice(0, 24)));
    if (res.ok) throw new Error('accepted truncated MLSMessage!');
    return `rejected (${res.error})`;
  });

  check('fault-09: trailing garbage bytes after MLSMessage rejected', () => {
    const res = JSON.parse(mls.inspect_mls_message(c1.commit_hex + 'deadbeef'));
    if (res.ok) throw new Error('accepted trailing bytes!');
    return `rejected (${res.error})`;
  });

  check('fault-10: wrong cipher_suite Welcome rejected on join', () => {
    const cs3Alice = mls.session_create(3, 'other-room', 'alice', '77'.repeat(32));
    const cs3Bob = JSON.parse(mls.gen_key_package_json(3, 'bob', '88'.repeat(32)));
    const cs3Commit = JSON.parse(mls.session_commit_add(cs3Alice, cs3Bob.key_package_hex, '99'.repeat(32)));
    // Try applying a CS3 commit to a CS1 group -> must reject!
    const res = JSON.parse(mls.session_process_commit(bob, cs3Commit.commit_hex));
    if (res.ok) throw new Error('accepted cross-group/cross-suite commit!');
    return `rejected (${res.error})`;
  });

  check('fault-11: removed member rejected when trying to decrypt new epoch', () => {
    const carolBundleJson = mls.gen_key_package_json(suite, 'carol', '61'.repeat(32));
    const carolBundle = JSON.parse(carolBundleJson);
    const cAdd = JSON.parse(mls.session_commit_add(alice, carolBundle.key_package_hex, '62'.repeat(32)));
    JSON.parse(mls.session_process_commit(bob, cAdd.commit_hex));
    const carol = mls.session_join_welcome(cAdd.welcome_hex, carolBundleJson);

    // Alice removes Bob (leaf 1).
    const cRem = JSON.parse(mls.session_commit_remove(alice, 1, '63'.repeat(32)));
    JSON.parse(mls.session_process_commit(carol, cRem.commit_hex));
    const bobRem = JSON.parse(mls.session_process_commit(bob, cRem.commit_hex));
    if (bobRem.ok) throw new Error('removed member processed own removal commit without error!');
    const postMsg = JSON.parse(mls.session_encrypt(alice, 'carol-only', 'aad', '31323334'));
    const carolDec = JSON.parse(mls.session_decrypt(carol, postMsg.wire_hex));
    if (!carolDec.ok || carolDec.plaintext !== 'carol-only') throw new Error('carol failed to decrypt');
    const bobDec = JSON.parse(mls.session_decrypt(bob, postMsg.wire_hex));
    if (bobDec.ok) throw new Error('removed member decrypted post-removal message!');
    return `removed member blocked from commit & epoch-${cRem.epoch} traffic`;
  });

  check('fault-12: intra-epoch Forward Secrecy erases SecretTree root & retains no epoch root secrets', () => {
    const fsAlice = mls.session_create(1, 'fs-check', 'alice', 'a1'.repeat(32));
    const fsBobBundleJson = mls.gen_key_package_json(1, 'bob', 'a2'.repeat(32));
    const fsBobBundle = JSON.parse(fsBobBundleJson);
    const fc1 = JSON.parse(mls.session_commit_add(fsAlice, fsBobBundle.key_package_hex, 'a3'.repeat(32)));
    const fsBob = mls.session_join_welcome(fc1.welcome_hex, fsBobBundleJson);

    const beforeAlice = JSON.parse(mls.session_fs_audit(fsAlice));
    const beforeBob = JSON.parse(mls.session_fs_audit(fsBob));
    if (beforeAlice.epoch_root_secrets_retained || beforeBob.epoch_root_secrets_retained) {
      throw new Error('Group unexpectedly retained epoch root secrets!');
    }
    const enc = JSON.parse(mls.session_encrypt(fsAlice, 'fs-ephemeral', 'aad', '41424344'));
    const dec = JSON.parse(mls.session_decrypt(fsBob, enc.wire_hex));
    if (!dec.ok || dec.plaintext !== 'fs-ephemeral') throw new Error('decrypt failed');

    const afterAlice = JSON.parse(mls.session_fs_audit(fsAlice));
    const afterBob = JSON.parse(mls.session_fs_audit(fsBob));
    if (afterAlice.secret_tree_root_present || afterBob.secret_tree_root_present) {
      throw new Error('SecretTree root secret was NOT erased after message consumption!');
    }
    if (afterBob.out_of_order_cached_keys !== 0) {
      throw new Error(`unexpected cached keys: ${afterBob.out_of_order_cached_keys}`);
    }
    const replay = JSON.parse(mls.session_decrypt(fsBob, enc.wire_hex));
    if (replay.ok) throw new Error('replayed message succeeded after FS erasure!');
    return `root erased on sender & receiver, cached=0, replay rejected`;
  });

  check('fault-13: duplicate KeyPackage re-add across epochs rejected (RFC 9420 §12.1.1)', () => {
    const dupAlice = mls.session_create(1, 'dup-room', 'alice', 'b1'.repeat(32));
    const dupBob = JSON.parse(mls.gen_key_package_json(1, 'bob', 'b2'.repeat(32)));
    const okAdd = JSON.parse(mls.session_commit_add(dupAlice, dupBob.key_package_hex, 'b3'.repeat(32)));
    if (!okAdd.ok) throw new Error(`initial add failed: ${okAdd.error}`);
    const dupAdd = JSON.parse(mls.session_commit_add(dupAlice, dupBob.key_package_hex, 'b4'.repeat(32)));
    if (dupAdd.ok) throw new Error('accepted duplicate KeyPackage re-add!');
    const snap = JSON.parse(mls.session_inspect(dupAlice));
    if (snap.epoch !== 1 || snap.member_count !== 2) {
      throw new Error(`state mutated after rejected duplicate add: epoch=${snap.epoch}, members=${snap.member_count}`);
    }
    return `rejected (${dupAdd.error}), state preserved at epoch=1 members=2`;
  });

  check('fault-14: replayed KeyPackage after member removal rejected (RFC 9420 §12.1.1 / §16.4)', () => {
    const repAlice = mls.session_create(1, 'rep-room', 'alice', 'c1'.repeat(32));
    const repBob = JSON.parse(mls.gen_key_package_json(1, 'bob', 'c2'.repeat(32)));
    const okAdd = JSON.parse(mls.session_commit_add(repAlice, repBob.key_package_hex, 'c3'.repeat(32)));
    if (!okAdd.ok) throw new Error(okAdd.error);
    const okRem = JSON.parse(mls.session_commit_remove(repAlice, 1, 'c4'.repeat(32)));
    if (!okRem.ok) throw new Error(okRem.error);
    const replayAdd = JSON.parse(mls.session_commit_add(repAlice, repBob.key_package_hex, 'c5'.repeat(32)));
    if (replayAdd.ok) throw new Error('accepted replayed KeyPackage after removal!');
    return `rejected (${replayAdd.error})`;
  });

  check('fault-15: encrypted Commit missing referenced Proposal rolls back SecretTree and succeeds on retry', () => {
    const rAlice = mls.session_create(1, 'retry-fault', 'alice', 'd1'.repeat(32));
    const rBobBundleJson = mls.gen_key_package_json(1, 'bob', 'd2'.repeat(32));
    const rBobBundle = JSON.parse(rBobBundleJson);
    const rc1 = JSON.parse(mls.session_commit_add(rAlice, rBobBundle.key_package_hex, 'd3'.repeat(32)));
    const rBob = mls.session_join_welcome(rc1.welcome_hex, rBobBundleJson);

    const rCarolBundle = JSON.parse(mls.gen_key_package_json(1, 'carol', 'd4'.repeat(32)));
    const prop = JSON.parse(mls.session_propose_add_encrypted(rAlice, rCarolBundle.key_package_hex, '01020304'));
    if (!prop.ok) throw new Error(`propose failed: ${prop.error}`);
    const encCommit = JSON.parse(mls.session_commit_staged_encrypted(rAlice, 'd5'.repeat(32), '05060708'));
    if (!encCommit.ok) throw new Error(`commit failed: ${encCommit.error}`);

    // Bob receives encrypted Commit BEFORE encrypted Proposal -> MUST fail WITHOUT burning ratchet!
    const failFirst = JSON.parse(mls.session_process_commit(rBob, encCommit.commit_hex));
    if (failFirst.ok) throw new Error('expected Commit to fail when referenced proposal is missing');
    const fsMid = JSON.parse(mls.session_fs_audit(rBob));
    if (!fsMid.secret_tree_root_present || fsMid.epoch !== 1) {
      throw new Error(`failed encrypted Commit mutated SecretTree or epoch: ${JSON.stringify(fsMid)}`);
    }

    // Bob stages missing encrypted Proposal, then retries the EXACT SAME encrypted Commit -> MUST succeed!
    const staged = JSON.parse(mls.session_stage_proposal(rBob, prop.proposal_hex));
    if (!staged.ok) throw new Error(`stage_proposal failed: ${staged.error}`);
    const retryOk = JSON.parse(mls.session_process_commit(rBob, encCommit.commit_hex));
    if (!retryOk.ok || retryOk.epoch !== 2 || retryOk.epoch_authenticator !== encCommit.epoch_authenticator) {
      throw new Error(`retry after staging proposal failed: ${JSON.stringify(retryOk)}`);
    }
    return `failed atomically (${failFirst.error}) -> staged proposal -> retry succeeded at epoch=2`;
  });

  const passed = cases.filter((c) => c.passed).length;
  const failed = cases.length - passed;
  console.log(`\nFAULT INJECTION SUMMARY: ${passed}/${cases.length} passed, ${failed} failed`);

  const report = { total: cases.length, passed, failed, cases };
  if (outPath) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (failed > 0) process.exit(1);
}

main();
