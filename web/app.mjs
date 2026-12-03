import * as engine from './engine.js';
import { CIPHER_SUITES, TreeKemStudio, computeTreeLayout } from './studio_controller.mjs';

const studio = new TreeKemStudio(engine);
const PRESET_NAMES = ['bob', 'carol', 'dave', 'eve', 'frank', 'grace', 'heidi', 'ivan'];
let nameCursor = 0;

const $ = (id) => document.getElementById(id);

function nextPresetName() {
  while (nameCursor < PRESET_NAMES.length) {
    const candidate = PRESET_NAMES[nameCursor++];
    if (!studio.members.has(candidate)) return candidate;
  }
  return `peer${studio.members.size + 1}`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function showBanner(msg, isError = false) {
  const el = $('status-banner');
  el.textContent = msg;
  el.className = isError ? 'banner banner-error' : 'banner banner-ok';
}

function renderTree(snapshot) {
  const svg = $('tree-svg');
  const layout = computeTreeLayout(snapshot ? snapshot.nodes : [], 760, 320);
  const parts = [];

  for (const e of layout.edges) {
    parts.push(`<line x1="${e.x1}" y1="${e.y1}" x2="${e.x2}" y2="${e.y2}" class="tree-edge" />`);
  }

  for (const nd of layout.items) {
    let cls = 'node-blank';
    let title = `n${nd.node}`;
    let sub = 'blank';
    if (nd.kind === 'leaf') {
      const m = studio.members.get(nd.identity);
      const isComp = m && m.compromisedEpoch !== null;
      cls = isComp ? 'node-compromised' : 'node-leaf';
      title = nd.identity;
      sub = `L${nd.leaf} · ${nd.encryption_key_prefix.slice(0, 6)}`;
    } else if (nd.kind === 'parent') {
      cls = 'node-parent';
      title = `P${nd.node}`;
      sub = nd.encryption_key_prefix.slice(0, 6);
    }
    const badge =
      nd.kind === 'parent' && nd.unmerged_leaves && nd.unmerged_leaves.length > 0
        ? `<text x="${nd.x}" y="${nd.y - 24}" text-anchor="middle" class="node-unmerged">unmerged:[${nd.unmerged_leaves.join(',')}]</text>`
        : '';

    parts.push(`
      <g class="tree-node ${cls}" data-node="${nd.node}">
        ${badge}
        <circle cx="${nd.x}" cy="${nd.y}" r="${nd.kind === 'leaf' ? 22 : 18}" />
        <text x="${nd.x}" y="${nd.y - 2}" text-anchor="middle" class="node-title">${escapeHtml(title)}</text>
        <text x="${nd.x}" y="${nd.y + 11}" text-anchor="middle" class="node-sub">${escapeHtml(sub)}</text>
      </g>
    `);
  }
  svg.innerHTML = parts.join('\n');

  svg.querySelectorAll('.tree-node').forEach((g) => {
    g.addEventListener('click', () => {
      const idx = Number(g.getAttribute('data-node'));
      const node = snapshot.nodes[idx];
      $('node-detail').textContent = JSON.stringify(node, null, 2);
    });
  });
}

function renderAll() {
  const snap = studio.getCanonicalSnapshot();
  if (!snap) return;

  $('metric-epoch').textContent = String(snap.epoch);
  $('metric-members').textContent = String(snap.member_count);
  $('metric-tree-bytes').textContent = `${snap.ratchet_tree_bytes} B`;
  $('metric-tree-hash').textContent = snap.tree_hash;
  $('metric-auth').textContent = snap.epoch_authenticator;
  const fs = snap.forward_secrecy;
  $('metric-fs').textContent = fs
    ? fs.secret_tree_root_present
      ? 'Active (root awaiting 1st msg)'
      : `Root erased · nodes=${fs.retained_tree_node_secrets}`
    : '-';

  const active = studio.activeMembers();
  const selects = [$('actor-select'), $('target-select'), $('sender-select')];
  for (const sel of selects) {
    const prev = sel.value;
    sel.innerHTML = active.map((n) => `<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`).join('');
    if (active.includes(prev)) sel.value = prev;
  }
  if (active.length > 1 && $('target-select').value === $('actor-select').value) {
    $('target-select').value = active.find((n) => n !== $('actor-select').value) || active[0];
  }

  $('member-list').innerHTML = [...studio.members.entries()]
    .map(([name, m]) => {
      let badge = '<span class="pill pill-ok">synced</span>';
      if (m.status === 'removed') badge = '<span class="pill pill-removed">evicted</span>';
      else if (m.compromisedEpoch !== null) badge = `<span class="pill pill-warn">compromised@ep${m.compromisedEpoch}</span>`;
      const leafTxt = m.status === 'active' ? `leaf ${studio.inspectMember(name).leaf_index}` : 'removed';
      return `<div class="member-row"><strong>${escapeHtml(name)}</strong><span class="muted">${leafTxt}</span>${badge}</div>`;
    })
    .join('');

  $('event-log').innerHTML = studio.events
    .map((ev) => {
      const inspectBtn = ev.wireHex
        ? `<button class="btn-mini" data-inspect="${ev.wireHex}">Inspect ${ev.wireBytes}B wire</button>`
        : '';
      return `
        <div class="event-item event-${ev.kind}">
          <div class="event-head">
            <span class="event-title">#${ev.id} ${escapeHtml(ev.title)}</span>
            ${inspectBtn}
          </div>
          <div class="event-detail">${escapeHtml(ev.detail)}</div>
        </div>
      `;
    })
    .join('');

  $('event-log').querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const hex = btn.getAttribute('data-inspect');
      $('wire-input').value = hex;
      const res = studio.inspectWire(hex);
      $('wire-output').textContent = JSON.stringify(res, null, 2);
    });
  });

  renderTree(snap);
}

function init() {
  const suiteSel = $('suite-select');
  suiteSel.innerHTML = CIPHER_SUITES.map((s) => `<option value="${s.id}">${s.short}: ${s.name}</option>`).join('');

  function startFresh() {
    nameCursor = 0;
    const suiteId = Number(suiteSel.value);
    const gid = $('group-id-input').value.trim() || 'moonmls-studio';
    studio.createGroup(suiteId, gid, 'alice');
    studio.addMember('alice', nextPresetName());
    $('new-member-input').value = nextPresetName();
    renderAll();
    showBanner(`Initialized RFC 9420 group "${gid}" on CipherSuite 0x000${suiteId} with Alice & Bob.`);
  }

  $('btn-reset').addEventListener('click', startFresh);
  suiteSel.addEventListener('change', startFresh);

  $('btn-add').addEventListener('click', () => {
    try {
      const actor = $('actor-select').value;
      const name = $('new-member-input').value.trim() || nextPresetName();
      studio.addMember(actor, name);
      $('new-member-input').value = nextPresetName();
      renderAll();
      showBanner(`${actor} added ${name} via KeyPackage + Welcome.`);
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-ext-join').addEventListener('click', () => {
    try {
      const name = $('new-member-input').value.trim() || nextPresetName();
      studio.externalJoin(name);
      $('new-member-input').value = nextPresetName();
      renderAll();
      showBanner(`${name} joined via RFC 9420 External Commit (GroupInfo, no Welcome).`);
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-update').addEventListener('click', () => {
    try {
      const actor = $('actor-select').value;
      const { healed } = studio.pcsUpdate(actor);
      renderAll();
      showBanner(
        healed
          ? `${actor} rotated TreeKEM path — Post-Compromise Security restored!`
          : `${actor} rotated TreeKEM UpdatePath and advanced the group epoch.`
      );
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-compromise').addEventListener('click', () => {
    try {
      const target = $('target-select').value;
      studio.simulateCompromise(target);
      renderAll();
      showBanner(`Simulated key compromise on ${target}. Now run "PCS Key Update" on ${target} to heal!`, true);
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-remove').addEventListener('click', () => {
    try {
      const actor = $('actor-select').value;
      const target = $('target-select').value;
      studio.removeMember(actor, target);
      renderAll();
      showBanner(`${actor} evicted ${target}; leaf blanked and keys rotated.`);
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-send').addEventListener('click', () => {
    try {
      const sender = $('sender-select').value;
      const text = $('msg-input').value || 'Hello MLS!';
      const { enc, deliveries } = studio.sendMessage(sender, text, 'studio-chat');
      $('wire-input').value = enc.wire_hex;
      $('wire-output').textContent = JSON.stringify(studio.inspectWire(enc.wire_hex), null, 2);
      $('delivery-list').innerHTML = deliveries
        .map((d) => {
          const badge = d.ok
            ? `<span class="pill pill-ok">decrypted (gen=${d.generation ?? 0})</span>`
            : `<span class="pill pill-removed">BLOCKED: ${escapeHtml(d.error || 'rejected')}</span>`;
          return `<div class="member-row"><strong>${escapeHtml(d.recipient)}</strong>${badge}</div>`;
        })
        .join('');
      renderAll();
      showBanner(`Encrypted ${enc.wire_bytes}-byte RFC 9420 PrivateMessage from ${sender}.`);
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-replay').addEventListener('click', () => {
    try {
      const active = studio.activeMembers();
      const target = active.find((n) => n !== studio.lastMessage?.sender) || active[0];
      const { rejected, result } = studio.replayLastMessage(target);
      renderAll();
      showBanner(
        rejected
          ? `Replay attack against ${target} was BLOCKED (${result.error}).`
          : `Replay was unexpectedly accepted!`,
        !rejected
      );
    } catch (e) {
      showBanner(String(e.message || e), true);
    }
  });

  $('btn-inspect').addEventListener('click', () => {
    const hex = $('wire-input').value.trim();
    if (!hex) return;
    $('wire-output').textContent = JSON.stringify(studio.inspectWire(hex), null, 2);
  });

  startFresh();
}

init();
