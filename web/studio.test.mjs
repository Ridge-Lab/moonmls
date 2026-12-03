import test from 'node:test';
import assert from 'node:assert/strict';
import * as engine from './engine.js';
import { TreeKemStudio, computeTreeLayout } from './studio_controller.mjs';

test('TreeKemStudio end-to-end: add, external join, compromise, PCS heal, replay block, remove, wire inspect', () => {
  const studio = new TreeKemStudio(engine);

  // 1. Create group + Add Bob via Welcome.
  const s0 = studio.createGroup(1, 'studio-test', 'alice');
  assert.equal(s0.epoch, 0);
  const { snapshot: s1 } = studio.addMember('alice', 'bob');
  assert.equal(s1.epoch, 1);
  assert.equal(s1.member_count, 2);

  // 2. Simulate Bob key compromise at Epoch 1 -> captures stale epoch-1 clone.
  const comp = studio.simulateCompromise('bob');
  assert.equal(comp.hasStaleClone, true);

  // 3. Carol joins via External Commit (no Welcome!).
  const { snapshot: s2 } = studio.externalJoin('carol');
  assert.equal(s2.epoch, 2);
  assert.equal(s2.member_count, 3);

  // 4. Bob performs PCS Key Update (Epoch 3) -> heals compromise!
  const { snapshot: s3, healed } = studio.pcsUpdate('bob');
  assert.equal(s3.epoch, 3);
  assert.equal(healed, true);

  // 5. Alice sends E2EE message: Bob & Carol decrypt, stale attacker clone BLOCKED!
  const { enc, deliveries } = studio.sendMessage('alice', 'post-pcs-studio-msg', 'aad');
  const bobDeliv = deliveries.find((d) => d.recipient === 'bob');
  const carolDeliv = deliveries.find((d) => d.recipient === 'carol');
  const atkDeliv = deliveries.find((d) => d.status === 'attacker_clone');
  assert.equal(bobDeliv.ok, true);
  assert.equal(bobDeliv.plaintext, 'post-pcs-studio-msg');
  assert.equal(carolDeliv.ok, true);
  assert.equal(atkDeliv.ok, false);

  // 5b. Forward Secrecy audit: SecretTree root secret erased on sender & receiver, no epoch root retained!
  const aliceFs = studio.inspectMember('alice').forward_secrecy;
  const bobFs = studio.inspectMember('bob').forward_secrecy;
  assert.equal(aliceFs.epoch_root_secrets_retained, false);
  assert.equal(aliceFs.secret_tree_root_present, false);
  assert.equal(bobFs.epoch_root_secrets_retained, false);
  assert.equal(bobFs.secret_tree_root_present, false);
  assert.equal(bobFs.out_of_order_cached_keys, 0);

  // 6. Replay attack against Bob MUST be rejected.
  const replay = studio.replayLastMessage('bob');
  assert.equal(replay.rejected, true);

  // 7. Wire inspector decodes the PrivateMessage cleanly.
  const inspected = studio.inspectWire(enc.wire_hex);
  assert.equal(inspected.ok, true);
  assert.equal(inspected.wire_format, 'mls_private_message');
  assert.equal(inspected.content_type, 'application');

  // 8. Remove Carol and verify layout coordinates for Ratchet Tree.
  const { snapshot: s4, targetRejected } = studio.removeMember('alice', 'carol');
  assert.equal(s4.epoch, 4);
  assert.equal(s4.member_count, 2);
  assert.equal(targetRejected, true);

  const layout = computeTreeLayout(s4.nodes);
  assert.equal(layout.items.length, s4.nodes.length);
  assert.ok(layout.edges.length >= 2);
});
