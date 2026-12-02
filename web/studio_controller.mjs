/**
 * Pure ES module controller for the Ridge-Lab/moonmls Browser TreeKEM Studio.
 * Zero DOM dependencies — shared directly by `web/app.mjs` and `web/studio.test.mjs`.
 */

export const CIPHER_SUITES = [
  { id: 1, short: 'CS1', name: 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519' },
  { id: 2, short: 'CS2', name: 'MLS_128_DHKEMP256_AES128GCM_SHA256_P256' },
  { id: 3, short: 'CS3', name: 'MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519' },
  { id: 4, short: 'CS4', name: 'MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448' },
  { id: 6, short: 'CS6', name: 'MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448' },
];

export class TreeKemStudio {
  constructor(engine) {
    this.engine = engine;
    this.seedCounter = 1;
    this.reset();
  }

  nextSeedHex() {
    const n = this.seedCounter++;
    return n.toString(16).padStart(64, '0');
  }

  nextReuseGuardHex() {
    const n = this.seedCounter++;
    return (n >>> 0).toString(16).padStart(8, '0');
  }

  reset() {
    this.suite = 1;
    this.groupId = 'moonmls-studio';
    this.members = new Map(); // name -> { handle, status: 'active' | 'removed', welcomeHex?, bundleJson?, compromisedEpoch? }
    this.clones = []; // { label, victim, epochCaptured, handle }
    this.latestGroupInfoHex = '';
    this.lastMessage = null; // { sender, wireHex, plaintext, epoch }
    this.events = [];
  }

  log(kind, title, detail, wireHex = '') {
    const entry = {
      id: this.events.length + 1,
      kind,
      title,
      detail,
      wireHex,
      wireBytes: wireHex ? wireHex.length / 2 : 0,
    };
    this.events.unshift(entry);
    if (this.events.length > 60) this.events.length = 60;
    return entry;
  }

  createGroup(suiteId = 1, groupId = 'moonmls-studio', creator = 'alice') {
    this.reset();
    this.suite = Number(suiteId);
    this.groupId = groupId || 'moonmls-studio';
    const handle = this.engine.session_create(this.suite, this.groupId, creator, this.nextSeedHex());
    this.members.set(creator, { handle, status: 'active', compromisedEpoch: null });
    const snap = this.inspectMember(creator);
    this.log(
      'create',
      `Created group "${this.groupId}"`,
      `Creator=${creator}, CipherSuite=0x000${this.suite}, Epoch=${snap.epoch}, TreeHash=${snap.tree_hash.slice(0, 16)}...`
    );
    return snap;
  }

  activeMembers() {
    return [...this.members.entries()].filter(([, m]) => m.status === 'active').map(([name]) => name);
  }

  inspectMember(name) {
    const m = this.members.get(name);
    if (!m) throw new Error(`Unknown member: ${name}`);
    const parsed = JSON.parse(this.engine.session_inspect(m.handle));
    if (!parsed.ok) throw new Error(parsed.error);
    return parsed;
  }

  getCanonicalSnapshot() {
    const active = this.activeMembers();
    if (active.length === 0) return null;
    return this.inspectMember(active[0]);
  }

  addMember(committerName, newMemberName) {
    if (!newMemberName || this.members.has(newMemberName)) {
      throw new Error(`Invalid or duplicate member name: ${newMemberName}`);
    }
    const committer = this.members.get(committerName);
    if (!committer || committer.status !== 'active') {
      throw new Error(`Committer ${committerName} is not an active member`);
    }
    const bundleJson = this.engine.gen_key_package_json(this.suite, newMemberName, this.nextSeedHex());
    const bundle = JSON.parse(bundleJson);
    if (!bundle.ok) throw new Error(bundle.error);

    const commitRes = JSON.parse(
      this.engine.session_commit_add(committer.handle, bundle.key_package_hex, this.nextSeedHex())
    );
    if (!commitRes.ok) throw new Error(commitRes.error);

    for (const [name, m] of this.members.entries()) {
      if (name === committerName || m.status !== 'active') continue;
      const p = JSON.parse(this.engine.session_process_commit(m.handle, commitRes.commit_hex));
      if (!p.ok) throw new Error(`${name} failed to process Add commit: ${p.error}`);
    }

    const joinedHandle = this.engine.session_join_welcome(commitRes.welcome_hex, bundleJson);
    this.members.set(newMemberName, {
      handle: joinedHandle,
      status: 'active',
      welcomeHex: commitRes.welcome_hex,
      bundleJson,
      compromisedEpoch: null,
    });
    this.latestGroupInfoHex = commitRes.group_info_hex;

    const snap = this.inspectMember(newMemberName);
    this.log(
      'add',
      `${committerName} added ${newMemberName} (Epoch ${snap.epoch})`,
      `Welcome=${commitRes.welcome_hex.length / 2}B, Commit=${commitRes.commit_hex.length / 2}B, Auth=${snap.epoch_authenticator.slice(0, 16)}...`,
      commitRes.welcome_hex
    );
    return { commitRes, snapshot: snap };
  }

  externalJoin(newMemberName) {
    if (!this.latestGroupInfoHex) {
      throw new Error('No GroupInfo available yet — add a member or run a Commit first');
    }
    if (!newMemberName || this.members.has(newMemberName)) {
      throw new Error(`Invalid or duplicate member name: ${newMemberName}`);
    }
    const ext = this.engine.session_join_external(this.latestGroupInfoHex, newMemberName, this.nextSeedHex());
    const joinedHandle = ext._0;
    const extCommitHex = ext._1;

    for (const [name, m] of this.members.entries()) {
      if (m.status !== 'active') continue;
      const p = JSON.parse(this.engine.session_process_commit(m.handle, extCommitHex));
      if (!p.ok) throw new Error(`${name} failed to process External Commit: ${p.error}`);
    }
    this.members.set(newMemberName, {
      handle: joinedHandle,
      status: 'active',
      compromisedEpoch: null,
    });
    const snap = this.inspectMember(newMemberName);
    this.log(
      'external',
      `${newMemberName} joined via External Commit (Epoch ${snap.epoch})`,
      `No Welcome needed (RFC 9420 §12.4.3.2). Commit=${extCommitHex.length / 2}B, Auth=${snap.epoch_authenticator.slice(0, 16)}...`,
      extCommitHex
    );
    return { commitHex: extCommitHex, snapshot: snap };
  }

  pcsUpdate(memberName) {
    const committer = this.members.get(memberName);
    if (!committer || committer.status !== 'active') {
      throw new Error(`${memberName} is not an active member`);
    }
    const res = JSON.parse(this.engine.session_commit_update(committer.handle, this.nextSeedHex()));
    if (!res.ok) throw new Error(res.error);

    for (const [name, m] of this.members.entries()) {
      if (name === memberName || m.status !== 'active') continue;
      const p = JSON.parse(this.engine.session_process_commit(m.handle, res.commit_hex));
      if (!p.ok) throw new Error(`${name} failed to process Update commit: ${p.error}`);
    }
    const wasCompromised = committer.compromisedEpoch !== null;
    committer.compromisedEpoch = null;
    this.latestGroupInfoHex = res.group_info_hex;

    const snap = this.inspectMember(memberName);
    this.log(
      'update',
      `${memberName} rotated TreeKEM path (Epoch ${snap.epoch})`,
      `${wasCompromised ? 'PCS HEALED! Compromised epoch clone locked out. ' : ''}Commit=${res.commit_hex.length / 2}B, Auth=${snap.epoch_authenticator.slice(0, 16)}...`,
      res.commit_hex
    );
    return { res, snapshot: snap, healed: wasCompromised };
  }

  removeMember(committerName, targetName) {
    if (committerName === targetName) {
      throw new Error('Choose another active member to remove the target');
    }
    const committer = this.members.get(committerName);
    const target = this.members.get(targetName);
    if (!committer || committer.status !== 'active') throw new Error(`Invalid committer: ${committerName}`);
    if (!target || target.status !== 'active') throw new Error(`Target is not active: ${targetName}`);

    const targetSnap = this.inspectMember(targetName);
    const res = JSON.parse(
      this.engine.session_commit_remove(committer.handle, targetSnap.leaf_index, this.nextSeedHex())
    );
    if (!res.ok) throw new Error(res.error);

    for (const [name, m] of this.members.entries()) {
      if (name === committerName || name === targetName || m.status !== 'active') continue;
      const p = JSON.parse(this.engine.session_process_commit(m.handle, res.commit_hex));
      if (!p.ok) throw new Error(`${name} failed to process Remove commit: ${p.error}`);
    }
    const targetBlocked = JSON.parse(this.engine.session_process_commit(target.handle, res.commit_hex));
    target.status = 'removed';
    this.latestGroupInfoHex = res.group_info_hex;

    const snap = this.inspectMember(committerName);
    this.log(
      'remove',
      `${committerName} removed ${targetName} (Epoch ${snap.epoch})`,
      `Leaf ${targetSnap.leaf_index} blanked. Evicted member commit rejected=${!targetBlocked.ok}. Auth=${snap.epoch_authenticator.slice(0, 16)}...`,
      res.commit_hex
    );
    return { res, snapshot: snap, targetRejected: !targetBlocked.ok };
  }

  simulateCompromise(victimName) {
    const victim = this.members.get(victimName);
    if (!victim || victim.status !== 'active') {
      throw new Error(`${victimName} is not an active member`);
    }
    const snap = this.inspectMember(victimName);
    // Capture a stale snapshot: if victim joined via Welcome at current epoch, clone directly;
    // otherwise mark the member compromised and keep a passive stale clone if available,
    // or demonstrate key theft on next PCS Update!
    let cloneHandle = null;
    if (victim.welcomeHex && victim.bundleJson) {
      try {
        cloneHandle = this.engine.session_join_welcome(victim.welcomeHex, victim.bundleJson);
      } catch {
        cloneHandle = null;
      }
    }
    victim.compromisedEpoch = snap.epoch;
    if (cloneHandle) {
      this.clones.push({
        label: `Attacker(${victimName}@ep${snap.epoch})`,
        victim: victimName,
        epochCaptured: snap.epoch,
        handle: cloneHandle,
      });
    }
    this.log(
      'compromise',
      `Simulated state compromise of ${victimName} at Epoch ${snap.epoch}`,
      `Click "PCS Key Update" on ${victimName} to rotate TreeKEM leaf & parent keys and restore Post-Compromise Security.`
    );
    return { victim: victimName, epoch: snap.epoch, hasStaleClone: Boolean(cloneHandle) };
  }

  sendMessage(senderName, plaintext, aad = 'studio') {
    const sender = this.members.get(senderName);
    if (!sender || sender.status !== 'active') {
      throw new Error(`${senderName} is not an active member`);
    }
    const enc = JSON.parse(
      this.engine.session_encrypt(sender.handle, plaintext, aad, this.nextReuseGuardHex())
    );
    if (!enc.ok) throw new Error(enc.error);

    const deliveries = [];
    for (const [name, m] of this.members.entries()) {
      if (name === senderName) continue;
      const dec = JSON.parse(this.engine.session_decrypt(m.handle, enc.wire_hex));
      deliveries.push({
        recipient: name,
        status: m.status,
        ok: dec.ok,
        plaintext: dec.ok ? dec.plaintext : null,
        generation: dec.ok ? dec.generation : null,
        error: dec.ok ? null : dec.error,
      });
    }
    for (const clone of this.clones) {
      const dec = JSON.parse(this.engine.session_decrypt(clone.handle, enc.wire_hex));
      deliveries.push({
        recipient: clone.label,
        status: 'attacker_clone',
        ok: dec.ok,
        plaintext: dec.ok ? dec.plaintext : null,
        error: dec.ok ? null : dec.error,
      });
    }

    this.lastMessage = {
      sender: senderName,
      wireHex: enc.wire_hex,
      wireBytes: enc.wire_bytes,
      plaintext,
      epoch: enc.epoch,
    };
    const okCount = deliveries.filter((d) => d.status === 'active' && d.ok).length;
    const blockedCount = deliveries.filter((d) => d.status !== 'active' && !d.ok).length;
    this.log(
      'message',
      `${senderName} sent PrivateMessage (${enc.wire_bytes}B, Epoch ${enc.epoch})`,
      `Decrypted by ${okCount} active member(s); blocked ${blockedCount} evicted/stale clone(s).`,
      enc.wire_hex
    );
    return { enc, deliveries };
  }

  replayLastMessage(receiverName) {
    if (!this.lastMessage) {
      throw new Error('Send an encrypted message first before testing replay rejection');
    }
    const recv = this.members.get(receiverName);
    if (!recv) throw new Error(`Unknown receiver: ${receiverName}`);
    const dec = JSON.parse(this.engine.session_decrypt(recv.handle, this.lastMessage.wireHex));
    this.log(
      dec.ok ? 'error' : 'replay',
      `Replay attack against ${receiverName}: ${dec.ok ? 'UNEXPECTEDLY ACCEPTED' : 'BLOCKED'}`,
      dec.ok ? 'Replay should have failed!' : `RFC 9420 Secret Tree rejected duplicate generation: ${dec.error}`,
      this.lastMessage.wireHex
    );
    return { rejected: !dec.ok, result: dec };
  }

  inspectWire(hex) {
    return JSON.parse(this.engine.inspect_mls_message(hex.trim()));
  }
}

/**
 * Compute deterministic SVG coordinates for an RFC 9420 LBBT Ratchet Tree.
 */
export function computeTreeLayout(nodes, width = 760, height = 340) {
  if (!nodes || nodes.length === 0) {
    return { width, height, items: [], edges: [] };
  }
  const n = nodes.length;
  const maxLevel = Math.max(...nodes.map((nd) => nd.level), 0);
  const padX = 56;
  const padY = 44;
  const usableW = Math.max(width - padX * 2, 100);
  const usableH = Math.max(height - padY * 2, 80);

  const items = nodes.map((nd, idx) => {
    const x = n === 1 ? width / 2 : padX + (idx / (n - 1)) * usableW;
    const y = maxLevel === 0 ? height / 2 : height - padY - (nd.level / maxLevel) * usableH;
    return { ...nd, x: Math.round(x), y: Math.round(y) };
  });

  const edges = [];
  for (let i = 0; i < n; i++) {
    const lv = items[i].level;
    if (lv === 0) continue;
    const step = 1 << (lv - 1);
    const leftIdx = i - step;
    const rightIdx = i + step;
    if (leftIdx >= 0 && leftIdx < n) {
      edges.push({ from: i, to: leftIdx, x1: items[i].x, y1: items[i].y, x2: items[leftIdx].x, y2: items[leftIdx].y });
    }
    if (rightIdx >= 0 && rightIdx < n) {
      edges.push({ from: i, to: rightIdx, x1: items[i].x, y1: items[i].y, x2: items[rightIdx].x, y2: items[rightIdx].y });
    }
  }
  return { width, height, items, edges };
}
