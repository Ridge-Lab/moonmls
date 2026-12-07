///|
/// Stateful RFC 9420 MLS Group state machine: creation, Welcome join,
/// Proposals (Add/Update/Remove/PSK/GroupContextExtensions), Commits (with TreeKEM),
/// encrypted Application messages, PSK registry, and MLS-Exporter.

///|
/// Result of committing proposals and advancing the group by one epoch.
pub struct CommitResult {
  commit_message : @types.MLSMessage
  welcome : @types.MLSMessage?
  group_info : @types.GroupInfo
}

///|
/// Result of decrypting a PrivateMessage carrying Application data.
#derive(Eq, Debug)
pub(all) struct DecryptedApplication {
  sender_leaf : UInt32
  generation : UInt32
  authenticated_data : Bytes
  plaintext : Bytes
}

///|
/// Maximum number of historical epoch resumption PSKs retained by a `Group`.
pub const MAX_RETAINED_RESUMPTION_PSKS : UInt64 = 64UL

///|
/// Forward-secrecy state snapshot for auditing secret erasure on a live `Group`.
#derive(Eq, Debug)
pub(all) struct ForwardSecrecyAudit {
  epoch : UInt64
  secret_tree_root_present : Bool
  retained_tree_node_secrets : Int32
  out_of_order_cached_keys : Int32
  pending_update_privs_count : Int32
  retained_resumption_psks_count : Int32
}

///|
/// Complete local state for one member of an MLS group.
/// Holds only `ActiveEpochSecrets` (never `encryption_secret`, `epoch_secret`,
/// `joiner_secret`, `welcome_secret`, or `confirmation_key`) so consumed message
/// keys cannot be reconstructed from live `Group` state (RFC 9420 §9.2, §16.4).
pub struct Group {
  suite : @types.CipherSuite
  mut context : @types.GroupContext
  mut ratchet_tree : @tree.RatchetTree
  mut priv_state : @tree.PrivateTreeState
  mut secrets : @key_schedule.ActiveEpochSecrets
  mut secret_tree : @secret_tree.SecretTree
  mut interim_transcript_hash : Bytes
  pending_proposals : Map[Bytes, (@types.Proposal, @types.Sender)]
  pending_update_privs : Map[Bytes, Bytes]
  external_psks : Map[Bytes, Bytes]
  resumption_psks : Map[UInt64, Bytes]
  consumed_kp_refs : Map[Bytes, Bool]
  consumed_init_keys : Map[Bytes, Bool]
  consumed_enc_keys : Map[Bytes, Bool]
}

///|
fn seed_consumed_enc_keys_from_tree(
  tree : @tree.RatchetTree,
) -> Map[Bytes, Bool] {
  let m : Map[Bytes, Bool] = Map([])
  let n = tree.n_leaves().reinterpret_as_int()
  for li = 0; li < n; li = li + 1 {
    match tree.leaf_at(li.reinterpret_as_uint()) {
      Some(l) => m[l.encryption_key] = true
      None => ()
    }
  }
  m
}

///|
fn store_resumption_psk_bounded(
  map : Map[UInt64, Bytes],
  epoch : UInt64,
  psk : Bytes,
) -> Unit {
  map[epoch] = psk
  if epoch >= MAX_RETAINED_RESUMPTION_PSKS {
    let min_keep = epoch - MAX_RETAINED_RESUMPTION_PSKS + 1UL
    let stale : Array[UInt64] = []
    for ep, _ in map {
      if ep < min_keep {
        stale.push(ep)
      }
    }
    for ep in stale {
      map.remove(ep)
    }
  }
}

///|
/// Create a new single-member MLS group at epoch 0 (RFC 9420 §11).
pub fn Group::create(
  suite : @types.CipherSuite,
  group_id : Bytes,
  identity : Bytes,
  seed : Bytes,
  extensions~ : Array[@types.Extension] = [],
) -> Group raise @types.MlsError {
  if group_id.length() == 0 {
    raise @types.MlsError("group_id cannot be empty")
  }
  let kp_bundle = generate_key_package(suite, identity, seed)
  let ratchet_tree = @tree.RatchetTree::new_single(
    kp_bundle.key_package.leaf_node,
  )
  let tree_hash = ratchet_tree.tree_hash(suite)
  let context : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: suite.to_u16(),
    group_id,
    epoch: 0UL,
    tree_hash,
    confirmed_transcript_hash: b"",
    extensions,
  }
  let ctx_bytes = @codec.encode_group_context_bytes(context)
  let init_seed = @crypto.deterministic_bytes(
    suite,
    seed,
    "group-init0",
    suite.hash_len(),
  )
  let secrets = @key_schedule.EpochSecrets::advance(
    suite,
    init_seed,
    @crypto.zeros(suite.hash_len()),
    @crypto.zeros(suite.hash_len()),
    ctx_bytes,
  )
  let secret_tree = @secret_tree.SecretTree::new(
    suite,
    secrets.encryption_secret,
    ratchet_tree.n_leaves(),
  )
  let priv_state = @tree.PrivateTreeState::new(
    0U,
    kp_bundle.encryption_priv,
    kp_bundle.signature_priv,
  )
  let res_psks : Map[UInt64, Bytes] = Map([])
  store_resumption_psk_bounded(res_psks, 0UL, secrets.resumption_psk)
  {
    suite,
    context,
    ratchet_tree,
    priv_state,
    secrets: secrets.into_active(),
    secret_tree,
    interim_transcript_hash: b"",
    pending_proposals: Map([]),
    pending_update_privs: Map([]),
    external_psks: Map([]),
    resumption_psks: res_psks,
    consumed_kp_refs: Map([]),
    consumed_init_keys: Map([]),
    consumed_enc_keys: seed_consumed_enc_keys_from_tree(ratchet_tree),
  }
}

///|
/// Register an external pre-shared key (`psk_id -> psk_bytes`) for PSK proposals/Welcomes.
pub fn Group::register_external_psk(
  self : Group,
  psk_id : Bytes,
  psk_bytes : Bytes,
) -> Unit {
  self.external_psks[psk_id] = psk_bytes
}

///|
pub fn Group::suite(self : Group) -> @types.CipherSuite {
  self.suite
}

///|
pub fn Group::group_id(self : Group) -> Bytes {
  self.context.group_id
}

///|
pub fn Group::epoch(self : Group) -> UInt64 {
  self.context.epoch
}

///|
pub fn Group::leaf_index(self : Group) -> UInt32 {
  self.priv_state.leaf_index
}

///|
pub fn Group::tree_hash(self : Group) -> Bytes {
  self.context.tree_hash
}

///|
pub fn Group::epoch_authenticator(self : Group) -> Bytes {
  self.secrets.epoch_authenticator
}

///|
pub fn Group::confirmed_transcript_hash(self : Group) -> Bytes {
  self.context.confirmed_transcript_hash
}

///|
pub fn Group::interim_transcript_hash(self : Group) -> Bytes {
  self.interim_transcript_hash
}

///|
pub fn Group::export_ratchet_tree(self : Group) -> Bytes raise @types.MlsError {
  self.ratchet_tree.encode()
}

///|
/// Export an application-specific secret via RFC 9420 §8.5 MLS-Exporter.
pub fn Group::export_secret(
  self : Group,
  label : String,
  context : Bytes,
  length : Int32,
) -> Bytes raise @types.MlsError {
  self.secrets.export_secret(label, context, length)
}

///|
/// List all active (non-blank) members as `(leaf_index, credential_identity)`.
pub fn Group::members(self : Group) -> Array[(UInt32, Bytes)] {
  let out : Array[(UInt32, Bytes)] = []
  let n = self.ratchet_tree.n_leaves().reinterpret_as_int()
  for i = 0; i < n; i = i + 1 {
    let li = i.reinterpret_as_uint()
    match self.ratchet_tree.leaf_at(li) {
      Some(leaf) => {
        let id = match leaf.credential {
          Basic(b) => b
          X509(certs) => if certs.length() > 0 { certs[0] } else { b"" }
        }
        out.push((li, id))
      }
      None => ()
    }
  }
  out
}

///|
/// Return the number of active non-blank members in the group.
pub fn Group::member_count(self : Group) -> Int32 {
  self.members().length()
}

///|
/// Inspect the current ratchet tree structure (for auditing/visualization).
pub fn Group::tree_snapshot(self : Group) -> Array[@types.TreeNode?] {
  self.ratchet_tree.copy().nodes
}

///|
/// Audit forward-secrecy retention invariants on the live `Group` state.
pub fn Group::forward_secrecy_audit(self : Group) -> ForwardSecrecyAudit {
  {
    epoch: self.context.epoch,
    secret_tree_root_present: self.secret_tree.has_root_secret(),
    retained_tree_node_secrets: self.secret_tree.retained_node_count(),
    out_of_order_cached_keys: self.secret_tree.out_of_order_count(),
    pending_update_privs_count: self.pending_update_privs.length(),
    retained_resumption_psks_count: self.resumption_psks.length(),
  }
}

///|
fn lookup_psk_from_maps(
  external_psks : Map[Bytes, Bytes],
  resumption_psks : Map[UInt64, Bytes],
  group_id : Bytes,
  id : @types.PreSharedKeyID,
) -> Bytes raise @types.MlsError {
  match id.psk {
    External(ext_id) =>
      match external_psks.get(ext_id) {
        Some(v) => v
        None => raise @types.MlsError("unknown external PSK")
      }
    Resumption(_, psk_gid, psk_epoch) =>
      if @crypto.constant_time_eq(psk_gid, group_id) {
        match resumption_psks.get(psk_epoch) {
          Some(v) => v
          None =>
            raise @types.MlsError(
              "unknown resumption PSK for epoch \{psk_epoch}",
            )
        }
      } else {
        raise @types.MlsError("resumption PSK group_id mismatch")
      }
  }
}

///|
/// RFC 9420 §12.4.3.1 Join an existing group by processing a Welcome message.
pub fn Group::join_from_welcome(
  welcome_msg : @types.MLSMessage,
  kp_bundle : KeyPackageBundle,
  external_tree~ : Bytes? = None,
  external_psks~ : Map[Bytes, Bytes] = Map([]),
) -> Group raise @types.MlsError {
  let welcome = match welcome_msg {
    Welcome(w) => w
    _ => raise @types.MlsError("expected MLSMessage(Welcome)")
  }
  if kp_bundle.init_priv.length() == 0 {
    raise @types.MlsError(
      "KeyPackage init_priv already consumed/erased (RFC 9420 §16.4)",
    )
  }
  let suite = @types.CipherSuite::from_u16(welcome.cipher_suite)
  let decrypted = decrypt_welcome(
    suite,
    welcome,
    kp_bundle.key_package,
    kp_bundle.init_priv,
    psk_id => {
      match psk_id.psk {
        External(eid) =>
          match external_psks.get(eid) {
            Some(v) => v
            None => raise @types.MlsError("missing external PSK for Welcome")
          }
        Resumption(_, _, _) =>
          raise @types.MlsError(
            "resumption PSK lookup not supplied for Welcome",
          )
      }
    },
  )
  let gi = decrypted.group_info
  let ratchet_tree = match extract_ratchet_tree_extension(gi.extensions) {
    Some(t) => t
    None =>
      match external_tree {
        Some(raw) => @tree.RatchetTree::decode(raw)
        None =>
          raise @types.MlsError(
            "ratchet tree not present in GroupInfo extensions and no external tree provided",
          )
      }
  }
  // Verify tree hash, parent hashes, leaf signatures, and key uniqueness (RFC 9420 §7.3, §12.4.3.1).
  let computed_th = ratchet_tree.tree_hash(suite)
  if !@crypto.constant_time_eq(computed_th, gi.group_context.tree_hash) {
    raise @types.MlsError("Welcome ratchet tree hash mismatch")
  }
  ratchet_tree.verify_parent_hashes(suite)
  ratchet_tree.verify_all_leaf_signatures(suite, gi.group_context.group_id)
  ratchet_tree.verify_key_uniqueness()

  // Verify GroupInfo signature & confirmation_tag.
  let signer_pub = ratchet_tree.leaf_signature_key(gi.signer)
  let secrets = verify_group_info(
    suite,
    gi,
    signer_pub,
    decrypted.group_secrets.joiner_secret,
    decrypted.psk_secret,
  )

  // Locate our own leaf index in the ratchet tree.
  let my_kp_leaf = kp_bundle.key_package.leaf_node
  let n_leaves = ratchet_tree.n_leaves().reinterpret_as_int()
  let mut my_leaf_idx = -1
  for i = 0; i < n_leaves; i = i + 1 {
    let li = i.reinterpret_as_uint()
    match ratchet_tree.leaf_at(li) {
      Some(leaf) =>
        if @crypto.constant_time_eq(
            leaf.encryption_key,
            my_kp_leaf.encryption_key,
          ) &&
          @crypto.constant_time_eq(leaf.signature_key, my_kp_leaf.signature_key) {
          my_leaf_idx = i
          break
        }
      None => ()
    }
  }
  if my_leaf_idx < 0 {
    raise @types.MlsError("joiner leaf node not found in Welcome ratchet tree")
  }
  let my_leaf = my_leaf_idx.reinterpret_as_uint()
  let priv_state = @tree.PrivateTreeState::new(
    my_leaf,
    kp_bundle.encryption_priv,
    kp_bundle.signature_priv,
  )

  // If Welcome includes path_secret, populate ancestor private keys from LCA(my_leaf, signer) to root.
  match decrypted.group_secrets.path_secret {
    Some(initial_ps) => {
      let lca = @treemath.common_ancestor(
        @treemath.leaf_to_node(my_leaf),
        @treemath.leaf_to_node(gi.signer),
        ratchet_tree.n_leaves(),
      )
      let fdp = ratchet_tree.filtered_direct_path(gi.signer)
      let mut found = false
      let mut ps = initial_ps
      for item in fdp {
        let (p_node, _) = item
        if p_node == lca {
          found = true
        }
        if found {
          let (sk, pk) = @tree.derive_node_key_pair(suite, ps)
          let expected_pk = ratchet_tree.node_encryption_key(p_node)
          if !@crypto.constant_time_eq(pk, expected_pk) {
            raise @types.MlsError(
              "Welcome path_secret public key mismatch at node \{p_node}",
            )
          }
          priv_state.set_node_priv(p_node, sk)
          ps = @crypto.derive_secret(suite, ps, "path")
        }
      }
    }
    None => ()
  }

  let interim_transcript_hash = @key_schedule.compute_interim_transcript_hash(
    suite,
    gi.group_context.confirmed_transcript_hash,
    gi.confirmation_tag,
  )
  let secret_tree = @secret_tree.SecretTree::new(
    suite,
    secrets.encryption_secret,
    ratchet_tree.n_leaves(),
  )
  let psk_copy : Map[Bytes, Bytes] = Map([])
  for k, v in external_psks {
    psk_copy[k] = v
  }
  let res_psks : Map[UInt64, Bytes] = Map([])
  store_resumption_psk_bounded(
    res_psks,
    gi.group_context.epoch,
    secrets.resumption_psk,
  )
  // Record the joiner's own KeyPackageRef and init_key as consumed so it can never be re-added.
  let consumed_kp_refs : Map[Bytes, Bool] = Map([])
  consumed_kp_refs[key_package_ref(suite, kp_bundle.key_package)] = true
  let consumed_init_keys : Map[Bytes, Bool] = Map([])
  consumed_init_keys[kp_bundle.key_package.init_key] = true
  // Forward Secrecy (RFC 9420 §16.4): erase single-use KeyPackage init_priv after Welcome join.
  kp_bundle.init_priv = b""
  {
    suite,
    context: gi.group_context,
    ratchet_tree,
    priv_state,
    secrets: secrets.into_active(),
    secret_tree,
    interim_transcript_hash,
    pending_proposals: Map([]),
    pending_update_privs: Map([]),
    external_psks: psk_copy,
    resumption_psks: res_psks,
    consumed_kp_refs,
    consumed_init_keys,
    consumed_enc_keys: seed_consumed_enc_keys_from_tree(ratchet_tree),
  }
}

///|
fn Group::wrap_handshake(
  self : Group,
  body : @types.FramedContentBody,
  confirmation_tag : Bytes?,
  reuse_guard : Bytes,
  encrypted : Bool,
) -> (@types.MLSMessage, @types.AuthenticatedContent) raise @types.MlsError {
  let content : @types.FramedContent = {
    group_id: self.context.group_id,
    epoch: self.context.epoch,
    sender: Member(self.priv_state.leaf_index),
    authenticated_data: b"",
    body,
  }
  if encrypted {
    let pm = @framing.protect_private_message(
      self.suite,
      content,
      self.context,
      self.priv_state.signature_priv,
      self.secret_tree,
      self.secrets.sender_data_secret,
      reuse_guard,
      confirmation_tag,
    )
    let tbs = @codec.encode_framed_content_tbs(
      @types.WireFormat::PrivateMessage,
      content,
      Some(self.context),
    )
    let sig = @crypto.sign_with_label(
      self.suite,
      self.priv_state.signature_priv,
      "FramedContentTBS",
      tbs,
    )
    let ac : @types.AuthenticatedContent = {
      wire_format: @types.WireFormat::PrivateMessage,
      content,
      auth: { signature: sig, confirmation_tag, },
    }
    (@types.MLSMessage::PrivateMessage(pm), ac)
  } else {
    let pub_msg = @framing.protect_public_message(
      self.suite,
      content,
      Some(self.context),
      self.priv_state.signature_priv,
      Some(self.secrets.membership_key),
      confirmation_tag,
    )
    let ac : @types.AuthenticatedContent = {
      wire_format: @types.WireFormat::PublicMessage,
      content: pub_msg.content,
      auth: pub_msg.auth,
    }
    (@types.MLSMessage::PublicMessage(pub_msg), ac)
  }
}

///|
fn Group::validate_staged_proposal_early(
  self : Group,
  proposal : @types.Proposal,
  sender : @types.Sender,
) -> Unit raise @types.MlsError {
  match proposal {
    Add(kp) => {
      verify_key_package(self.suite, kp)
      let kpref = key_package_ref(self.suite, kp)
      if self.consumed_kp_refs.contains(kpref) {
        raise @types.MlsError(
          "duplicate or replayed KeyPackage rejected (RFC 9420 §12.1.1)",
        )
      }
      if self.consumed_init_keys.contains(kp.init_key) {
        raise @types.MlsError(
          "duplicate or replayed KeyPackage init_key rejected (RFC 9420 §12.2)",
        )
      }
      if self.consumed_enc_keys.contains(kp.leaf_node.encryption_key) ||
        self.ratchet_tree.contains_encryption_key(kp.leaf_node.encryption_key) {
        raise @types.MlsError(
          "duplicate or replayed leaf encryption_key rejected (RFC 9420 §7.3)",
        )
      }
    }
    Update(leaf) => {
      let li = match sender {
        Member(idx) => idx
        _ => raise @types.MlsError("Update proposal sender must be a Member")
      }
      match leaf.leaf_node_source {
        Update => ()
        _ =>
          raise @types.MlsError(
            "Update proposal leaf_node_source must be update (2) (RFC 9420 §12.1.2)",
          )
      }
      let prev_leaf = match self.ratchet_tree.leaf_at(li) {
        Some(l) => l
        None =>
          raise @types.MlsError("Update proposal targets blank leaf \{li}")
      }
      if @crypto.constant_time_eq(leaf.encryption_key, prev_leaf.encryption_key) ||
        self.consumed_enc_keys.contains(leaf.encryption_key) {
        raise @types.MlsError(
          "Update proposal must rotate to a fresh encryption_key (RFC 9420 §12.1.2)",
        )
      }
      @tree.verify_leaf_signature(
        self.suite,
        leaf,
        Some(self.context.group_id),
        Some(li),
      )
    }
    Remove(removed) =>
      if self.ratchet_tree.leaf_at(removed) is None {
        raise @types.MlsError(
          "Remove proposal targets blank or out-of-range leaf \{removed} (RFC 9420 §12.1.3)",
        )
      }
    _ => ()
  }
}

///|
/// Create and locally stage a Proposal message (Add, Update, Remove, PSK, or GroupContextExtensions).
pub fn Group::propose(
  self : Group,
  proposal : @types.Proposal,
  reuse_guard~ : Bytes = b"\x00\x00\x00\x00",
  encrypted~ : Bool = false,
) -> (@types.MLSMessage, Bytes) raise @types.MlsError {
  self.validate_staged_proposal_early(
    proposal,
    Member(self.priv_state.leaf_index),
  )
  let (msg, ac) = self.wrap_handshake(
    Proposal(proposal),
    None,
    reuse_guard,
    encrypted,
  )
  let pref = proposal_ref(self.suite, ac)
  self.pending_proposals[pref] = (proposal, ac.content.sender)
  (msg, pref)
}

///|
/// Create and locally stage a self-Update proposal with fresh leaf encryption key material.
pub fn Group::propose_update(
  self : Group,
  new_key_seed : Bytes,
  reuse_guard~ : Bytes = b"\x00\x00\x00\x00",
  encrypted~ : Bool = false,
) -> (@types.MLSMessage, Bytes) raise @types.MlsError {
  let old_leaf = match self.ratchet_tree.leaf_at(self.priv_state.leaf_index) {
    Some(l) => l
    None => raise @types.MlsError("own leaf is blank")
  }
  let enc_ikm = @crypto.deterministic_bytes(
    self.suite,
    new_key_seed,
    "update-enc",
    self.suite.kem_secret_len(),
  )
  let (new_enc_priv, new_enc_pub) = @crypto.kem_derive_key_pair(
    self.suite,
    enc_ikm,
  )
  let unsigned : @types.LeafNode = {
    ..old_leaf,
    encryption_key: new_enc_pub,
    leaf_node_source: Update,
    signature: b"",
  }
  let tbs = @codec.encode_leaf_node_tbs(
    unsigned,
    Some(self.context.group_id),
    Some(self.priv_state.leaf_index),
  )
  let sig = @crypto.sign_with_label(
    self.suite,
    self.priv_state.signature_priv,
    "LeafNodeTBS",
    tbs,
  )
  let new_leaf : @types.LeafNode = { ..unsigned, signature: sig, }
  let res = self.propose(Update(new_leaf), reuse_guard~, encrypted~)
  self.pending_update_privs[new_enc_pub] = new_enc_priv
  res
}

///|
/// Receive and stage a Proposal (PublicMessage or PrivateMessage) from any group member.
/// Fully atomic: if group_id/epoch, message type, or early validation fails, `secret_tree`
/// and `pending_proposals` remain completely unmodified.
pub fn Group::stage_proposal(
  self : Group,
  msg : @types.MLSMessage,
) -> Bytes raise @types.MlsError {
  match msg {
    PrivateMessage(pm) =>
      match pm.content_type {
        Proposal => ()
        _ => raise @types.MlsError("expected Proposal message")
      }
    _ => ()
  }
  let (ac, private_consumed) = self.unprotect_handshake_peek(msg)
  if !@crypto.constant_time_eq(ac.content.group_id, self.context.group_id) ||
    ac.content.epoch != self.context.epoch {
    raise @types.MlsError("proposal group_id or epoch mismatch")
  }
  let prop = match ac.content.body {
    Proposal(p) => p
    _ => raise @types.MlsError("expected Proposal message")
  }
  self.validate_staged_proposal_early(prop, ac.content.sender)
  let pref = proposal_ref(self.suite, ac)
  // All checks succeeded: commit ratchet erasure (RFC 9420 §9.2) and stage proposal atomically.
  match private_consumed {
    Some((ct, sd)) =>
      ignore(
        self.secret_tree.key_nonce_for_generation(
          sd.leaf_index,
          ct,
          sd.generation,
        ),
      )
    None => ()
  }
  self.pending_proposals[pref] = (prop, ac.content.sender)
  pref
}

///|
fn Group::unprotect_handshake_peek(
  self : Group,
  msg : @types.MLSMessage,
) -> (@types.AuthenticatedContent, (@types.ContentType, @types.SenderData)?) raise @types.MlsError {
  match msg {
    PublicMessage(pm) => {
      let sig_pub = match pm.content.sender {
        Member(li) => self.ratchet_tree.leaf_signature_key(li)
        NewMemberProposal =>
          match pm.content.body {
            Proposal(Add(kp)) => kp.leaf_node.signature_key
            _ =>
              raise @types.MlsError(
                "NewMemberProposal only valid for Add proposals",
              )
          }
        NewMemberCommit =>
          match pm.content.body {
            Commit(c) =>
              match c.path {
                Some(up) => up.leaf_node.signature_key
                None =>
                  raise @types.MlsError("NewMemberCommit requires UpdatePath")
              }
            _ => raise @types.MlsError("NewMemberCommit requires Commit")
          }
        External(_) =>
          raise @types.MlsError("external sender lookup not configured")
      }
      let ac = @framing.unprotect_public_message(
        self.suite,
        pm,
        Some(self.context),
        sig_pub,
        Some(self.secrets.membership_key),
      )
      (ac, None)
    }
    PrivateMessage(pm) => {
      let (ac, sd) = @framing.unprotect_private_message_peek(
        self.suite,
        pm,
        self.context,
        self.secret_tree,
        self.secrets.sender_data_secret,
        li => self.ratchet_tree.leaf_signature_key(li),
      )
      (ac, Some((pm.content_type, sd)))
    }
    _ => raise @types.MlsError("expected PublicMessage or PrivateMessage")
  }
}

///|
priv struct AppliedProposals {
  tree_after : @tree.RatchetTree
  added_kps : Array[(@types.KeyPackage, UInt32)]
  added_kp_refs : Array[Bytes]
  added_init_keys : Array[Bytes]
  new_leaf_enc_keys : Array[Bytes]
  psk_ids : Array[@types.PreSharedKeyID]
  new_extensions : Array[@types.Extension]
  path_required : Bool
  updated_self_enc_pub : Bytes?
}

///|
/// Apply a resolved proposal list in RFC 9420 §12.4.2 canonical order:
/// Updates -> Removes -> Adds -> PSKs -> GroupContextExtensions,
/// enforcing RFC 9420 §7.3, §12.1.1–§12.1.3, and §12.2 key uniqueness,
/// single-use KeyPackage replay rejection, and proposal-list validity rules.
fn apply_proposals(
  suite : @types.CipherSuite,
  base_tree : @tree.RatchetTree,
  base_extensions : Array[@types.Extension],
  group_id : Bytes,
  my_leaf : UInt32,
  committer_leaf : UInt32?,
  consumed_kp_refs : Map[Bytes, Bool],
  consumed_init_keys : Map[Bytes, Bool],
  consumed_enc_keys : Map[Bytes, Bool],
  resolved : Array[(@types.Proposal, @types.Sender)],
) -> AppliedProposals raise @types.MlsError {
  let next_tree = base_tree.copy()
  let mut path_required = resolved.length() == 0
  let mut updated_self_enc_pub : Bytes? = None

  // Pre-scan proposal-list structural invariants (RFC 9420 §12.2).
  let updated_leaves : Map[UInt32, Bool] = Map([])
  let removed_leaves : Map[UInt32, Bool] = Map([])
  let seen_psk_bytes : Map[Bytes, Bool] = Map([])
  let mut gce_count = 0
  let mut ext_init_count = 0
  for item in resolved {
    let (prop, sender) = item
    match prop {
      Update(_) => {
        let li = match sender {
          Member(idx) => idx
          _ => raise @types.MlsError("Update proposal sender must be a Member")
        }
        match committer_leaf {
          Some(cl) =>
            if li == cl {
              raise @types.MlsError(
                "Commit MUST NOT include committer's own Update proposal (RFC 9420 §12.2)",
              )
            }
          None => ()
        }
        if updated_leaves.contains(li) {
          raise @types.MlsError(
            "duplicate Update proposal for leaf \{li} in same Commit (RFC 9420 §12.2)",
          )
        }
        updated_leaves[li] = true
      }
      Remove(removed) => {
        match committer_leaf {
          Some(cl) =>
            if removed == cl {
              raise @types.MlsError(
                "Commit MUST NOT include Remove targeting committer (RFC 9420 §12.2)",
              )
            }
          None => ()
        }
        if removed_leaves.contains(removed) {
          raise @types.MlsError(
            "duplicate Remove proposal for leaf \{removed} in same Commit (RFC 9420 §12.2)",
          )
        }
        removed_leaves[removed] = true
      }
      GroupContextExtensions(_) => {
        gce_count = gce_count + 1
        if gce_count > 1 {
          raise @types.MlsError(
            "multiple GroupContextExtensions proposals in same Commit (RFC 9420 §12.2)",
          )
        }
      }
      PreSharedKey(id) => {
        let w = @codec.Writer::new()
        @codec.encode_psk_id(w, id)
        let key_bytes = w.to_bytes()
        if seen_psk_bytes.contains(key_bytes) {
          raise @types.MlsError(
            "duplicate PreSharedKey proposal in same Commit (RFC 9420 §12.2)",
          )
        }
        seen_psk_bytes[key_bytes] = true
      }
      ExternalInit(_) => {
        ext_init_count = ext_init_count + 1
        if committer_leaf is Some(_) || ext_init_count > 1 {
          raise @types.MlsError(
            "ExternalInit proposal is only valid once in a NewMemberCommit (RFC 9420 §12.2)",
          )
        }
      }
      _ => ()
    }
  }
  for li, _ in updated_leaves {
    if removed_leaves.contains(li) {
      raise @types.MlsError(
        "Commit MUST NOT contain both Update and Remove for leaf \{li} (RFC 9420 §12.2)",
      )
    }
  }

  // 1. Updates
  let new_leaf_enc_keys : Array[Bytes] = []
  for item in resolved {
    let (prop, sender) = item
    match prop {
      Update(leaf) => {
        let li = match sender {
          Member(idx) => idx
          _ => raise @types.MlsError("Update proposal sender must be a Member")
        }
        match leaf.leaf_node_source {
          Update => ()
          _ =>
            raise @types.MlsError(
              "Update proposal leaf_node_source must be update (2) (RFC 9420 §12.1.2)",
            )
        }
        let prev_leaf = match next_tree.leaf_at(li) {
          Some(l) => l
          None =>
            raise @types.MlsError("Update proposal targets blank leaf \{li}")
        }
        if @crypto.constant_time_eq(
            leaf.encryption_key,
            prev_leaf.encryption_key,
          ) ||
          consumed_enc_keys.contains(leaf.encryption_key) {
          raise @types.MlsError(
            "Update proposal must rotate to a fresh encryption_key (RFC 9420 §12.1.2)",
          )
        }
        @tree.verify_leaf_signature(suite, leaf, Some(group_id), Some(li))
        next_tree.update_leaf(li, leaf)
        new_leaf_enc_keys.push(leaf.encryption_key)
        if li == my_leaf {
          updated_self_enc_pub = Some(leaf.encryption_key)
        }
        path_required = true
      }
      _ => ()
    }
  }

  // 2. Removes
  for item in resolved {
    let (prop, _) = item
    match prop {
      Remove(removed) => {
        if next_tree.leaf_at(removed) is None {
          raise @types.MlsError(
            "Remove proposal targets blank or out-of-range leaf \{removed} (RFC 9420 §12.1.3)",
          )
        }
        next_tree.remove_leaf(removed)
        path_required = true
      }
      _ => ()
    }
  }

  // 3. Adds — enforce KeyPackage single-use, init_key, encryption_key, and signature_key uniqueness!
  let added_kps : Array[(@types.KeyPackage, UInt32)] = []
  let added_kp_refs : Array[Bytes] = []
  let added_init_keys : Array[Bytes] = []
  let batch_kp_refs : Map[Bytes, Bool] = Map([])
  let batch_init_keys : Map[Bytes, Bool] = Map([])
  for item in resolved {
    let (prop, _) = item
    match prop {
      Add(kp) => {
        verify_key_package(suite, kp)
        let kpref = key_package_ref(suite, kp)
        if consumed_kp_refs.contains(kpref) || batch_kp_refs.contains(kpref) {
          raise @types.MlsError(
            "duplicate or replayed KeyPackage rejected (RFC 9420 §12.1.1 / §12.2)",
          )
        }
        if consumed_init_keys.contains(kp.init_key) ||
          batch_init_keys.contains(kp.init_key) {
          raise @types.MlsError(
            "duplicate or replayed KeyPackage init_key rejected (RFC 9420 §12.2)",
          )
        }
        if next_tree.contains_encryption_key(kp.init_key) {
          raise @types.MlsError(
            "KeyPackage init_key collides with existing tree encryption_key (RFC 9420 §7.3)",
          )
        }
        if consumed_enc_keys.contains(kp.leaf_node.encryption_key) ||
          next_tree.contains_encryption_key(kp.leaf_node.encryption_key) {
          raise @types.MlsError(
            "duplicate or replayed leaf encryption_key rejected on Add (RFC 9420 §7.3)",
          )
        }
        if next_tree.contains_signature_key(kp.leaf_node.signature_key) {
          raise @types.MlsError(
            "duplicate leaf signature_key rejected on Add (RFC 9420 §7.3)",
          )
        }
        batch_kp_refs[kpref] = true
        batch_init_keys[kp.init_key] = true
        added_kp_refs.push(kpref)
        added_init_keys.push(kp.init_key)
        new_leaf_enc_keys.push(kp.leaf_node.encryption_key)
        let assigned = next_tree.add_leaf(kp.leaf_node)
        added_kps.push((kp, assigned))
      }
      _ => ()
    }
  }

  // Verify full post-proposal tree key uniqueness across all leaves and parents (RFC 9420 §7.3).
  next_tree.verify_key_uniqueness()

  // 4. PSKs
  let psk_ids : Array[@types.PreSharedKeyID] = []
  for item in resolved {
    let (prop, _) = item
    match prop {
      PreSharedKey(id) => psk_ids.push(id)
      _ => ()
    }
  }

  // 5. GroupContextExtensions
  let mut new_extensions = base_extensions
  for item in resolved {
    let (prop, _) = item
    match prop {
      GroupContextExtensions(exts) => {
        new_extensions = exts
        path_required = true
      }
      _ => ()
    }
  }

  {
    tree_after: next_tree,
    added_kps,
    added_kp_refs,
    added_init_keys,
    new_leaf_enc_keys,
    psk_ids,
    new_extensions,
    path_required,
    updated_self_enc_pub,
  }
}

///|
/// Commit a list of inline proposals (plus all currently staged proposals if
/// `include_staged=true`), advancing the group to `epoch + 1`, and returning
/// the Commit MLSMessage, optional Welcome MLSMessage (if any Adds), and signed GroupInfo.
pub fn Group::commit(
  self : Group,
  inline_proposals~ : Array[@types.Proposal] = [],
  include_staged~ : Bool = true,
  leaf_secret_seed : Bytes,
  hpke_seed : Bytes,
  reuse_guard~ : Bytes = b"\x00\x00\x00\x00",
  encrypted~ : Bool = false,
  include_ratchet_tree~ : Bool = true,
  force_path~ : Bool = true,
) -> CommitResult raise @types.MlsError {
  let prop_or_refs : Array[@types.ProposalOrRef] = []
  let resolved : Array[(@types.Proposal, @types.Sender)] = []

  if include_staged {
    for pref, pair in self.pending_proposals {
      prop_or_refs.push(Reference(pref))
      resolved.push(pair)
    }
  }
  for prop in inline_proposals {
    prop_or_refs.push(Proposal(prop))
    resolved.push((prop, Member(self.priv_state.leaf_index)))
  }

  let applied = apply_proposals(
    self.suite,
    self.ratchet_tree,
    self.context.extensions,
    self.context.group_id,
    self.priv_state.leaf_index,
    Some(self.priv_state.leaf_index),
    self.consumed_kp_refs,
    self.consumed_init_keys,
    self.consumed_enc_keys,
    resolved,
  )
  let excluded_leaves : Array[UInt32] = []
  for item in applied.added_kps {
    let (_, li) = item
    excluded_leaves.push(li)
  }

  let new_epoch = self.context.epoch + 1UL
  let provisional_ctx_builder = fn(th : Bytes) -> Bytes raise @types.MlsError {
    @codec.encode_group_context_bytes({
      version: @types.PROTOCOL_VERSION_MLS10,
      cipher_suite: self.suite.to_u16(),
      group_id: self.context.group_id,
      epoch: new_epoch,
      tree_hash: th,
      confirmed_transcript_hash: self.context.confirmed_transcript_hash,
      extensions: applied.new_extensions,
    })
  }

  let need_path = force_path ||
    applied.path_required ||
    applied.added_kps.length() > 0
  let (commit_path, commit_secret, final_tree, next_priv, path_secrets_opt) : (
    @types.UpdatePath?,
    Bytes,
    @tree.RatchetTree,
    @tree.PrivateTreeState,
    Array[Bytes]?,
  ) = if need_path {
    let leaf_secret = @crypto.deterministic_bytes(
      self.suite,
      leaf_secret_seed,
      "commit-ls-\{new_epoch}",
      self.suite.hash_len(),
    )
    let created = applied.tree_after.create_update_path(
      self.suite,
      self.context.group_id,
      self.priv_state,
      leaf_secret,
      hpke_seed,
      excluded_leaves,
      provisional_ctx_builder,
    )
    (
      Some(created.update_path),
      created.commit_secret,
      created.new_tree,
      created.new_private_state,
      Some(created.path_secrets),
    )
  } else {
    (
      None,
      @crypto.zeros(self.suite.hash_len()),
      applied.tree_after,
      self.priv_state.copy(),
      None,
    )
  }

  let commit : @types.Commit = { proposals: prop_or_refs, path: commit_path, }
  let wire_fmt : @types.WireFormat = if encrypted {
    PrivateMessage
  } else {
    PublicMessage
  }
  let fc : @types.FramedContent = {
    group_id: self.context.group_id,
    epoch: self.context.epoch,
    sender: Member(self.priv_state.leaf_index),
    authenticated_data: b"",
    body: Commit(commit),
  }
  let tbs = @codec.encode_framed_content_tbs(wire_fmt, fc, Some(self.context))
  let commit_sig = @crypto.sign_with_label(
    self.suite,
    self.priv_state.signature_priv,
    "FramedContentTBS",
    tbs,
  )
  let new_confirmed_th = @key_schedule.compute_confirmed_transcript_hash(
    self.suite,
    self.interim_transcript_hash,
    wire_fmt,
    fc,
    commit_sig,
  )
  let new_tree_hash = final_tree.tree_hash(self.suite)
  let new_context : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: self.suite.to_u16(),
    group_id: self.context.group_id,
    epoch: new_epoch,
    tree_hash: new_tree_hash,
    confirmed_transcript_hash: new_confirmed_th,
    extensions: applied.new_extensions,
  }
  let new_ctx_bytes = @codec.encode_group_context_bytes(new_context)

  let psk_pairs : Array[(@types.PreSharedKeyID, Bytes)] = []
  for pid in applied.psk_ids {
    let val = lookup_psk_from_maps(
      self.external_psks,
      self.resumption_psks,
      self.context.group_id,
      pid,
    )
    psk_pairs.push((pid, val))
  }
  let psk_secret = @key_schedule.compute_psk_secret(self.suite, psk_pairs)
  let new_secrets = @key_schedule.EpochSecrets::advance(
    self.suite,
    self.secrets.init_secret,
    commit_secret,
    psk_secret,
    new_ctx_bytes,
  )
  let confirmation_tag = @key_schedule.compute_confirmation_tag(
    self.suite,
    new_secrets.confirmation_key,
    new_confirmed_th,
  )
  let new_interim_th = @key_schedule.compute_interim_transcript_hash(
    self.suite,
    new_confirmed_th,
    confirmation_tag,
  )

  // Verify final post-UpdatePath tree key uniqueness and prepare next SecretTree
  // BEFORE constructing any PrivateMessage Commit (ensuring full committer-side atomicity).
  final_tree.verify_key_uniqueness()
  let next_secret_tree = @secret_tree.SecretTree::new(
    self.suite,
    new_secrets.encryption_secret,
    final_tree.n_leaves(),
  )

  // Construct signed GroupInfo (optionally embedding ratchet_tree extension).
  let gi_exts : Array[@types.Extension] = []
  if include_ratchet_tree {
    gi_exts.push({
      extension_type: @types.EXT_RATCHET_TREE,
      extension_data: final_tree.encode(),
    })
  }
  let (_, ext_pub) = new_secrets.external_key_pair()
  gi_exts.push({
    extension_type: @types.EXT_EXTERNAL_PUB,
    extension_data: ext_pub,
  })
  let unsigned_gi : @types.GroupInfo = {
    group_context: new_context,
    extensions: gi_exts,
    confirmation_tag,
    signer: self.priv_state.leaf_index,
    signature: b"",
  }
  let gi_tbs = @codec.encode_group_info_tbs(unsigned_gi)
  let gi_sig = @crypto.sign_with_label(
    self.suite,
    self.priv_state.signature_priv,
    "GroupInfoTBS",
    gi_tbs,
  )
  let group_info : @types.GroupInfo = { ..unsigned_gi, signature: gi_sig, }

  // Build Welcome if there were Add proposals.
  let welcome_opt : @types.MLSMessage? = if applied.added_kps.length() > 0 {
    let gi_w = @codec.Writer::new()
    @codec.encode_group_info(gi_w, group_info)
    let (w_key, w_nonce) = @key_schedule.welcome_key_nonce(
      self.suite,
      new_secrets.welcome_secret,
    )
    let enc_gi = @crypto.aead_seal(
      self.suite,
      w_key,
      w_nonce,
      b"",
      gi_w.to_bytes(),
    )
    let fdp = final_tree.filtered_direct_path(self.priv_state.leaf_index)
    let egs_list : Array[@types.EncryptedGroupSecrets] = []
    let mut w_idx = 0
    for item in applied.added_kps {
      let (kp, added_leaf) = item
      let path_sec_for_joiner : Bytes? = match path_secrets_opt {
        None => None
        Some(p_secs) => {
          let lca = @treemath.common_ancestor(
            @treemath.leaf_to_node(self.priv_state.leaf_index),
            @treemath.leaf_to_node(added_leaf),
            final_tree.n_leaves(),
          )
          let mut found_ps : Bytes? = None
          for i = 0; i < fdp.length(); i = i + 1 {
            let (p_node, _) = fdp[i]
            if p_node == lca {
              found_ps = Some(p_secs[i])
              break
            }
          }
          found_ps
        }
      }
      let gs_bytes = @codec.encode_group_secrets({
        joiner_secret: new_secrets.joiner_secret,
        path_secret: path_sec_for_joiner,
        psks: applied.psk_ids,
      })
      let eph = @crypto.deterministic_bytes(
        self.suite,
        hpke_seed,
        "welcome-eph-\{w_idx}",
        self.suite.kem_secret_len(),
      )
      w_idx = w_idx + 1
      let ct = @crypto.encrypt_with_label(
        self.suite,
        kp.init_key,
        "Welcome",
        enc_gi,
        gs_bytes,
        eph,
      )
      egs_list.push({
        new_member: key_package_ref(self.suite, kp),
        encrypted_group_secrets: ct,
      })
    }
    Some(
      @types.MLSMessage::Welcome({
        cipher_suite: self.suite.to_u16(),
        secrets: egs_list,
        encrypted_group_info: enc_gi,
      }),
    )
  } else {
    None
  }

  // Construct final Commit MLSMessage as the last fallible step before replacing self.secret_tree.
  let commit_msg : @types.MLSMessage = if encrypted {
    let pm = @framing.protect_private_message(
      self.suite,
      fc,
      self.context,
      self.priv_state.signature_priv,
      self.secret_tree,
      self.secrets.sender_data_secret,
      reuse_guard,
      Some(confirmation_tag),
    )
    PrivateMessage(pm)
  } else {
    let auth : @types.FramedContentAuthData = {
      signature: commit_sig,
      confirmation_tag: Some(confirmation_tag),
    }
    let mtag = @framing.compute_membership_tag(
      self.suite,
      self.secrets.membership_key,
      fc,
      auth,
      self.context,
    )
    PublicMessage({ content: fc, auth, membership_tag: Some(mtag), })
  }

  // Transition committer's own group state atomically, retaining only ActiveEpochSecrets.
  self.context = new_context
  self.ratchet_tree = final_tree
  self.priv_state = next_priv
  self.secrets = new_secrets.into_active()
  self.secret_tree = next_secret_tree
  self.interim_transcript_hash = new_interim_th
  self.pending_proposals.clear()
  self.pending_update_privs.clear()
  for kpref in applied.added_kp_refs {
    self.consumed_kp_refs[kpref] = true
  }
  for ik in applied.added_init_keys {
    self.consumed_init_keys[ik] = true
  }
  for ek in applied.new_leaf_enc_keys {
    self.consumed_enc_keys[ek] = true
  }
  match commit_path {
    Some(up) => self.consumed_enc_keys[up.leaf_node.encryption_key] = true
    None => ()
  }
  store_resumption_psk_bounded(
    self.resumption_psks,
    new_epoch,
    new_secrets.resumption_psk,
  )

  { commit_message: commit_msg, welcome: welcome_opt, group_info, }
}

///|
/// Process a received Commit MLSMessage (PublicMessage or PrivateMessage) from another
/// member, verifying proposals, UpdatePath, and confirmation_tag atomically before
/// transitioning the group to `epoch + 1`.
pub fn Group::process_commit(
  self : Group,
  msg : @types.MLSMessage,
) -> Unit raise @types.MlsError {
  match msg {
    PrivateMessage(pm) =>
      match pm.content_type {
        Commit => ()
        _ => raise @types.MlsError("expected Commit message")
      }
    _ => ()
  }
  // Peek/authenticate Commit WITHOUT mutating `self.secret_tree` so any failure
  // (e.g. missing referenced proposal, invalid UpdatePath, bad confirmation_tag)
  // leaves `self` — including ratchet generations — 100% unmodified and safely retryable.
  let (ac, _) = self.unprotect_handshake_peek(msg)
  if !@crypto.constant_time_eq(ac.content.group_id, self.context.group_id) ||
    ac.content.epoch != self.context.epoch {
    raise @types.MlsError("Commit group_id or epoch mismatch")
  }
  let commit = match ac.content.body {
    Commit(c) => c
    _ => raise @types.MlsError("expected Commit message")
  }
  let confirmation_tag = match ac.auth.confirmation_tag {
    Some(t) => t
    None => raise @types.MlsError("Commit missing confirmation_tag")
  }
  let mut external_init_kem : Bytes? = None
  let sender_leaf_res : Result[UInt32, Bool] = match ac.content.sender {
    Member(li) => Ok(li)
    NewMemberCommit => Err(true)
    _ =>
      raise @types.MlsError(
        "only Member and NewMemberCommit commits are supported by process_commit",
      )
  }

  // Resolve all ProposalOrRef items, rejecting duplicate ProposalRefs (RFC 9420 §12.4.1).
  let resolved : Array[(@types.Proposal, @types.Sender)] = []
  let seen_prop_refs : Map[Bytes, Bool] = Map([])
  for item in commit.proposals {
    match item {
      Proposal(p) => {
        match p {
          ExternalInit(kem_out) => external_init_kem = Some(kem_out)
          _ => ()
        }
        resolved.push((p, ac.content.sender))
      }
      Reference(pref) => {
        if seen_prop_refs.contains(pref) {
          raise @types.MlsError(
            "duplicate ProposalRef in Commit (RFC 9420 §12.4.1)",
          )
        }
        seen_prop_refs[pref] = true
        match self.pending_proposals.get(pref) {
          Some(pair) => resolved.push(pair)
          None =>
            raise @types.MlsError("Commit references unknown proposal ref")
        }
      }
    }
  }

  let committer_opt : UInt32? = match sender_leaf_res {
    Ok(li) => Some(li)
    Err(_) => None
  }
  let applied = apply_proposals(
    self.suite,
    self.ratchet_tree,
    self.context.extensions,
    self.context.group_id,
    self.priv_state.leaf_index,
    committer_opt,
    self.consumed_kp_refs,
    self.consumed_init_keys,
    self.consumed_enc_keys,
    resolved,
  )

  // Check if we were removed by this Commit!
  if applied.tree_after.leaf_at(self.priv_state.leaf_index) is None {
    raise @types.MlsError(
      "local member was removed from the group by this Commit",
    )
  }

  let (sender_leaf, init_secret_for_epoch) : (UInt32, Bytes) = match
    sender_leaf_res {
    Ok(li) => (li, self.secrets.init_secret)
    Err(_) => {
      let kem_out = match external_init_kem {
        Some(k) => k
        None =>
          raise @types.MlsError("External Commit missing ExternalInit proposal")
      }
      let up = match commit.path {
        Some(p) => p
        None => raise @types.MlsError("External Commit requires UpdatePath")
      }
      if self.consumed_enc_keys.contains(up.leaf_node.encryption_key) ||
        applied.tree_after.contains_encryption_key(up.leaf_node.encryption_key) {
        raise @types.MlsError(
          "External Commit duplicate or replayed leaf encryption_key rejected (RFC 9420 §7.3)",
        )
      }
      if applied.tree_after.contains_signature_key(up.leaf_node.signature_key) {
        raise @types.MlsError(
          "External Commit duplicate leaf signature_key rejected (RFC 9420 §7.3)",
        )
      }
      let (ext_priv, _) = self.secrets.external_key_pair()
      let ext_init = @crypto.hpke_export_base_r(
        self.suite,
        ext_priv,
        kem_out,
        b"MLS 1.0 external init secret",
        self.suite.hash_len(),
      )
      let assigned = applied.tree_after.add_leaf(up.leaf_node)
      (assigned, ext_init)
    }
  }

  let working_priv = self.priv_state.copy()
  match applied.updated_self_enc_pub {
    Some(new_pub) =>
      match self.pending_update_privs.get(new_pub) {
        Some(new_sk) => {
          working_priv.set_leaf_encryption_priv(new_sk)
          working_priv.clear_node_privs()
        }
        None =>
          raise @types.MlsError("missing private key for committed self-update")
      }
    None => ()
  }

  let excluded_leaves : Array[UInt32] = []
  for item in applied.added_kps {
    let (_, li) = item
    excluded_leaves.push(li)
  }

  let new_epoch = self.context.epoch + 1UL
  let provisional_ctx_builder = fn(th : Bytes) -> Bytes raise @types.MlsError {
    @codec.encode_group_context_bytes({
      version: @types.PROTOCOL_VERSION_MLS10,
      cipher_suite: self.suite.to_u16(),
      group_id: self.context.group_id,
      epoch: new_epoch,
      tree_hash: th,
      confirmed_transcript_hash: self.context.confirmed_transcript_hash,
      extensions: applied.new_extensions,
    })
  }

  let (commit_secret, final_tree, next_priv) = match commit.path {
    Some(up) => {
      let processed = applied.tree_after.process_update_path(
        self.suite,
        self.context.group_id,
        sender_leaf,
        up,
        excluded_leaves,
        working_priv,
        provisional_ctx_builder,
      )
      (processed.commit_secret, processed.new_tree, processed.new_private_state)
    }
    None => {
      if applied.path_required {
        raise @types.MlsError(
          "Commit omitted UpdatePath even though proposals require one (RFC 9420 §12.4.1)",
        )
      }
      (@crypto.zeros(self.suite.hash_len()), applied.tree_after, working_priv)
    }
  }

  let new_confirmed_th = @key_schedule.compute_confirmed_transcript_hash(
    self.suite,
    self.interim_transcript_hash,
    ac.wire_format,
    ac.content,
    ac.auth.signature,
  )
  let new_tree_hash = final_tree.tree_hash(self.suite)
  let new_context : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: self.suite.to_u16(),
    group_id: self.context.group_id,
    epoch: new_epoch,
    tree_hash: new_tree_hash,
    confirmed_transcript_hash: new_confirmed_th,
    extensions: applied.new_extensions,
  }
  let new_ctx_bytes = @codec.encode_group_context_bytes(new_context)

  let psk_pairs : Array[(@types.PreSharedKeyID, Bytes)] = []
  for pid in applied.psk_ids {
    let val = lookup_psk_from_maps(
      self.external_psks,
      self.resumption_psks,
      self.context.group_id,
      pid,
    )
    psk_pairs.push((pid, val))
  }
  let psk_secret = @key_schedule.compute_psk_secret(self.suite, psk_pairs)
  let new_secrets = @key_schedule.EpochSecrets::advance(
    self.suite,
    init_secret_for_epoch,
    commit_secret,
    psk_secret,
    new_ctx_bytes,
  )
  let expected_tag = @key_schedule.compute_confirmation_tag(
    self.suite,
    new_secrets.confirmation_key,
    new_confirmed_th,
  )
  if !@crypto.constant_time_eq(expected_tag, confirmation_tag) {
    raise @types.MlsError("Commit confirmation_tag verification failed")
  }
  let new_interim_th = @key_schedule.compute_interim_transcript_hash(
    self.suite,
    new_confirmed_th,
    confirmation_tag,
  )
  let next_secret_tree = @secret_tree.SecretTree::new(
    self.suite,
    new_secrets.encryption_secret,
    final_tree.n_leaves(),
  )

  // Verify final post-UpdatePath tree key uniqueness (RFC 9420 §7.3).
  final_tree.verify_key_uniqueness()

  // Atomic state commit after every cryptographic verification has succeeded.
  // Retain only ActiveEpochSecrets (dropping encryption_secret, epoch_secret, joiner_secret, etc.).
  self.context = new_context
  self.ratchet_tree = final_tree
  self.priv_state = next_priv
  self.secrets = new_secrets.into_active()
  self.secret_tree = next_secret_tree
  self.interim_transcript_hash = new_interim_th
  self.pending_proposals.clear()
  self.pending_update_privs.clear()
  for kpref in applied.added_kp_refs {
    self.consumed_kp_refs[kpref] = true
  }
  for ik in applied.added_init_keys {
    self.consumed_init_keys[ik] = true
  }
  for ek in applied.new_leaf_enc_keys {
    self.consumed_enc_keys[ek] = true
  }
  match commit.path {
    Some(up) => self.consumed_enc_keys[up.leaf_node.encryption_key] = true
    None => ()
  }
  store_resumption_psk_bounded(
    self.resumption_psks,
    new_epoch,
    new_secrets.resumption_psk,
  )
}

///|
/// Encrypt application plaintext as an RFC 9420 §6.3 PrivateMessage.
pub fn Group::encrypt_application(
  self : Group,
  plaintext : Bytes,
  authenticated_data~ : Bytes = b"",
  reuse_guard~ : Bytes = b"\x00\x00\x00\x00",
  padding_len~ : Int32 = 0,
) -> @types.MLSMessage raise @types.MlsError {
  let content : @types.FramedContent = {
    group_id: self.context.group_id,
    epoch: self.context.epoch,
    sender: Member(self.priv_state.leaf_index),
    authenticated_data,
    body: Application(plaintext),
  }
  let pm = @framing.protect_private_message(
    self.suite,
    content,
    self.context,
    self.priv_state.signature_priv,
    self.secret_tree,
    self.secrets.sender_data_secret,
    reuse_guard,
    None,
    padding_len~,
  )
  @types.MLSMessage::PrivateMessage(pm)
}

///|
/// Decrypt and authenticate an encrypted RFC 9420 §6.3 PrivateMessage carrying Application data.
pub fn Group::decrypt_application(
  self : Group,
  msg : @types.MLSMessage,
) -> DecryptedApplication raise @types.MlsError {
  let pm = match msg {
    PrivateMessage(p) => p
    _ =>
      raise @types.MlsError(
        "application data must be carried in a PrivateMessage",
      )
  }
  if !@crypto.constant_time_eq(pm.group_id, self.context.group_id) ||
    pm.epoch != self.context.epoch {
    raise @types.MlsError("PrivateMessage group_id or epoch mismatch")
  }
  match pm.content_type {
    Application => ()
    _ =>
      raise @types.MlsError("PrivateMessage does not contain Application data")
  }
  let (ac, sd) = @framing.unprotect_private_message(
    self.suite,
    pm,
    self.context,
    self.secret_tree,
    self.secrets.sender_data_secret,
    li => self.ratchet_tree.leaf_signature_key(li),
  )
  match ac.content.body {
    Application(pt) =>
      {
        sender_leaf: sd.leaf_index,
        generation: sd.generation,
        authenticated_data: ac.content.authenticated_data,
        plaintext: pt,
      }
    _ =>
      raise @types.MlsError("PrivateMessage does not contain Application data")
  }
}

///|
/// Extract the `external_pub` extension (ExtensionType = 4) from GroupInfo extensions.
pub fn extract_external_pub_extension(
  extensions : Array[@types.Extension],
) -> Bytes? {
  for ext in extensions {
    if ext.extension_type == @types.EXT_EXTERNAL_PUB {
      return Some(ext.extension_data)
    }
  }
  None
}

///|
/// RFC 9420 §12.4.3.2 External Join: join a group solely from a signed `GroupInfo`
/// (with `external_pub` and `ratchet_tree`), producing both the joined `Group` and
/// the `PublicMessage(Commit)` with `Sender::NewMemberCommit` to broadcast to existing members.
pub fn Group::join_external(
  group_info : @types.GroupInfo,
  identity : Bytes,
  seed : Bytes,
  leaf_secret_seed : Bytes,
  hpke_seed : Bytes,
  external_tree~ : Bytes? = None,
) -> (Group, @types.MLSMessage) raise @types.MlsError {
  let suite = @types.CipherSuite::from_u16(
    group_info.group_context.cipher_suite,
  )
  let ext_pub = match extract_external_pub_extension(group_info.extensions) {
    Some(pk) => pk
    None =>
      raise @types.MlsError("GroupInfo missing external_pub extension (type 4)")
  }
  let base_tree = match extract_ratchet_tree_extension(group_info.extensions) {
    Some(t) => t
    None =>
      match external_tree {
        Some(raw) => @tree.RatchetTree::decode(raw)
        None =>
          raise @types.MlsError(
            "GroupInfo missing ratchet_tree extension and no external tree supplied",
          )
      }
  }
  if !@crypto.constant_time_eq(
      base_tree.tree_hash(suite),
      group_info.group_context.tree_hash,
    ) {
    raise @types.MlsError("GroupInfo tree_hash mismatch")
  }
  base_tree.verify_parent_hashes(suite)
  base_tree.verify_all_leaf_signatures(suite, group_info.group_context.group_id)
  base_tree.verify_key_uniqueness()
  let signer_pub = base_tree.leaf_signature_key(group_info.signer)
  let gi_tbs = @codec.encode_group_info_tbs(group_info)
  if !@crypto.verify_with_label(
      suite,
      signer_pub,
      "GroupInfoTBS",
      gi_tbs,
      group_info.signature,
    ) {
    raise @types.MlsError("GroupInfo signature verification failed")
  }

  let eph = @crypto.deterministic_bytes(
    suite,
    hpke_seed,
    "ext-init-eph",
    suite.kem_secret_len(),
  )
  let (kem_output, init_secret_ext) = @crypto.hpke_export_base_s(
    suite,
    ext_pub,
    eph,
    b"MLS 1.0 external init secret",
    suite.hash_len(),
  )

  let kp_bundle = generate_key_package(suite, identity, seed)
  if base_tree.contains_encryption_key(
      kp_bundle.key_package.leaf_node.encryption_key,
    ) ||
    base_tree.contains_signature_key(
      kp_bundle.key_package.leaf_node.signature_key,
    ) {
    raise @types.MlsError(
      "External Join key material collides with existing group member (RFC 9420 §7.3)",
    )
  }
  let working_tree = base_tree.copy()
  let assigned_leaf = working_tree.add_leaf(kp_bundle.key_package.leaf_node)
  let priv_init = @tree.PrivateTreeState::new(
    assigned_leaf,
    kp_bundle.encryption_priv,
    kp_bundle.signature_priv,
  )
  let new_epoch = group_info.group_context.epoch + 1UL
  let provisional_ctx_builder = fn(th : Bytes) -> Bytes raise @types.MlsError {
    @codec.encode_group_context_bytes({
      version: @types.PROTOCOL_VERSION_MLS10,
      cipher_suite: suite.to_u16(),
      group_id: group_info.group_context.group_id,
      epoch: new_epoch,
      tree_hash: th,
      confirmed_transcript_hash: group_info.group_context.confirmed_transcript_hash,
      extensions: group_info.group_context.extensions,
    })
  }
  let leaf_secret = @crypto.deterministic_bytes(
    suite,
    leaf_secret_seed,
    "ext-commit-ls-\{new_epoch}",
    suite.hash_len(),
  )
  let created = working_tree.create_update_path(
    suite,
    group_info.group_context.group_id,
    priv_init,
    leaf_secret,
    hpke_seed,
    [],
    provisional_ctx_builder,
  )
  let commit : @types.Commit = {
    proposals: [Proposal(ExternalInit(kem_output))],
    path: Some(created.update_path),
  }
  let fc : @types.FramedContent = {
    group_id: group_info.group_context.group_id,
    epoch: group_info.group_context.epoch,
    sender: NewMemberCommit,
    authenticated_data: b"",
    body: Commit(commit),
  }
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PublicMessage,
    fc,
    Some(group_info.group_context),
  )
  let commit_sig = @crypto.sign_with_label(
    suite,
    kp_bundle.signature_priv,
    "FramedContentTBS",
    tbs,
  )
  let interim_before = @key_schedule.compute_interim_transcript_hash(
    suite,
    group_info.group_context.confirmed_transcript_hash,
    group_info.confirmation_tag,
  )
  let new_confirmed_th = @key_schedule.compute_confirmed_transcript_hash(
    suite,
    interim_before,
    @types.WireFormat::PublicMessage,
    fc,
    commit_sig,
  )
  let new_tree_hash = created.new_tree.tree_hash(suite)
  let new_context : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: suite.to_u16(),
    group_id: group_info.group_context.group_id,
    epoch: new_epoch,
    tree_hash: new_tree_hash,
    confirmed_transcript_hash: new_confirmed_th,
    extensions: group_info.group_context.extensions,
  }
  let new_secrets = @key_schedule.EpochSecrets::advance(
    suite,
    init_secret_ext,
    created.commit_secret,
    @crypto.zeros(suite.hash_len()),
    @codec.encode_group_context_bytes(new_context),
  )
  let confirmation_tag = @key_schedule.compute_confirmation_tag(
    suite,
    new_secrets.confirmation_key,
    new_confirmed_th,
  )
  let new_interim_th = @key_schedule.compute_interim_transcript_hash(
    suite, new_confirmed_th, confirmation_tag,
  )
  let ext_commit_msg = @types.MLSMessage::PublicMessage({
    content: fc,
    auth: { signature: commit_sig, confirmation_tag: Some(confirmation_tag), },
    membership_tag: None,
  })
  created.new_tree.verify_key_uniqueness()
  let res_psks : Map[UInt64, Bytes] = Map([])
  store_resumption_psk_bounded(res_psks, new_epoch, new_secrets.resumption_psk)
  let joined : Group = {
    suite,
    context: new_context,
    ratchet_tree: created.new_tree,
    priv_state: created.new_private_state,
    secrets: new_secrets.into_active(),
    secret_tree: @secret_tree.SecretTree::new(
      suite,
      new_secrets.encryption_secret,
      created.new_tree.n_leaves(),
    ),
    interim_transcript_hash: new_interim_th,
    pending_proposals: Map([]),
    pending_update_privs: Map([]),
    external_psks: Map([]),
    resumption_psks: res_psks,
    consumed_kp_refs: Map([]),
    consumed_init_keys: Map([]),
    consumed_enc_keys: seed_consumed_enc_keys_from_tree(created.new_tree),
  }
  (joined, ext_commit_msg)
}
