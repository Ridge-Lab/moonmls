///|
/// RFC 9420 TLS wire encoders and strict canonical decoders for all protocol structs.

///|
pub fn encode_extension(
  w : Writer,
  ext : @types.Extension,
) -> Unit raise @types.MlsError {
  w.write_u16(ext.extension_type)
  w.write_vlbytes(ext.extension_data)
}

///|
pub fn decode_extension(r : Reader) -> @types.Extension raise @types.MlsError {
  let extension_type = r.read_u16()
  let extension_data = r.read_vlbytes()
  { extension_type, extension_data, }
}

///|
pub fn encode_extensions(
  w : Writer,
  exts : Array[@types.Extension],
) -> Unit raise @types.MlsError {
  w.write_vl_vec(sub => {
    for ext in exts {
      encode_extension(sub, ext)
    }
  })
}

///|
pub fn decode_extensions(
  r : Reader,
) -> Array[@types.Extension] raise @types.MlsError {
  r.read_vl_vec(decode_extension)
}

///|
pub fn encode_credential(
  w : Writer,
  cred : @types.Credential,
) -> Unit raise @types.MlsError {
  match cred {
    Basic(identity) => {
      w.write_u16(1U)
      w.write_vlbytes(identity)
    }
    X509(certs) => {
      w.write_u16(2U)
      w.write_vl_vec(sub => {
        for cert in certs {
          sub.write_vlbytes(cert)
        }
      })
    }
  }
}

///|
pub fn decode_credential(r : Reader) -> @types.Credential raise @types.MlsError {
  match r.read_u16() {
    1U => Basic(r.read_vlbytes())
    2U => X509(r.read_vl_vec(sub => sub.read_vlbytes()))
    other => raise @types.MlsError("unsupported credential type: \{other}")
  }
}

///|
pub fn encode_capabilities(
  w : Writer,
  cap : @types.Capabilities,
) -> Unit raise @types.MlsError {
  w.write_vl_vec(sub => {
    for v in cap.versions {
      sub.write_u16(v)
    }
  })
  w.write_vl_vec(sub => {
    for v in cap.ciphersuites {
      sub.write_u16(v)
    }
  })
  w.write_vl_vec(sub => {
    for v in cap.extensions {
      sub.write_u16(v)
    }
  })
  w.write_vl_vec(sub => {
    for v in cap.proposals {
      sub.write_u16(v)
    }
  })
  w.write_vl_vec(sub => {
    for v in cap.credentials {
      sub.write_u16(v)
    }
  })
}

///|
pub fn decode_capabilities(
  r : Reader,
) -> @types.Capabilities raise @types.MlsError {
  let versions = r.read_vl_vec(sub => sub.read_u16())
  let ciphersuites = r.read_vl_vec(sub => sub.read_u16())
  let extensions = r.read_vl_vec(sub => sub.read_u16())
  let proposals = r.read_vl_vec(sub => sub.read_u16())
  let credentials = r.read_vl_vec(sub => sub.read_u16())
  { versions, ciphersuites, extensions, proposals, credentials, }
}

///|
/// Encode the common prefix of LeafNode (everything before signature / TBS context).
pub fn encode_leaf_node_body(
  w : Writer,
  leaf : @types.LeafNode,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(leaf.encryption_key)
  w.write_vlbytes(leaf.signature_key)
  encode_credential(w, leaf.credential)
  encode_capabilities(w, leaf.capabilities)
  match leaf.leaf_node_source {
    KeyPackage(life) => {
      w.write_u8(b'\x01')
      w.write_u64(life.not_before)
      w.write_u64(life.not_after)
    }
    Update => w.write_u8(b'\x02')
    Commit(parent_hash) => {
      w.write_u8(b'\x03')
      w.write_vlbytes(parent_hash)
    }
  }
  encode_extensions(w, leaf.extensions)
}

///|
/// RFC 9420 §7.2 LeafNodeTBS encoding for signing/verifying a LeafNode.
pub fn encode_leaf_node_tbs(
  leaf : @types.LeafNode,
  group_id : Bytes?,
  leaf_index : UInt32?,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  encode_leaf_node_body(w, leaf)
  match leaf.leaf_node_source {
    KeyPackage(_) => ()
    Update | Commit(_) =>
      match (group_id, leaf_index) {
        (Some(gid), Some(idx)) => {
          w.write_vlbytes(gid)
          w.write_u32(idx)
        }
        _ =>
          raise @types.MlsError(
            "group_id and leaf_index are required for Update/Commit LeafNodeTBS",
          )
      }
  }
  w.to_bytes()
}

///|
pub fn encode_leaf_node(
  w : Writer,
  leaf : @types.LeafNode,
) -> Unit raise @types.MlsError {
  encode_leaf_node_body(w, leaf)
  w.write_vlbytes(leaf.signature)
}

///|
pub fn decode_leaf_node(r : Reader) -> @types.LeafNode raise @types.MlsError {
  let encryption_key = r.read_vlbytes()
  let signature_key = r.read_vlbytes()
  let credential = decode_credential(r)
  let capabilities = decode_capabilities(r)
  let leaf_node_source : @types.LeafNodeSource = match r.read_u8() {
    b'\x01' => {
      let not_before = r.read_u64()
      let not_after = r.read_u64()
      KeyPackage({ not_before, not_after, })
    }
    b'\x02' => Update
    b'\x03' => Commit(r.read_vlbytes())
    other =>
      raise @types.MlsError("invalid leaf_node_source: \{other.to_int()}")
  }
  let extensions = decode_extensions(r)
  let signature = r.read_vlbytes()
  {
    encryption_key,
    signature_key,
    credential,
    capabilities,
    leaf_node_source,
    extensions,
    signature,
  }
}

///|
pub fn encode_parent_node(
  w : Writer,
  node : @types.ParentNode,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(node.encryption_key)
  w.write_vlbytes(node.parent_hash)
  w.write_vl_vec(sub => {
    for leaf_idx in node.unmerged_leaves {
      sub.write_u32(leaf_idx)
    }
  })
}

///|
pub fn decode_parent_node(
  r : Reader,
) -> @types.ParentNode raise @types.MlsError {
  let encryption_key = r.read_vlbytes()
  let parent_hash = r.read_vlbytes()
  let unmerged_leaves = r.read_vl_vec(sub => sub.read_u32())
  { encryption_key, parent_hash, unmerged_leaves, }
}

///|
pub fn encode_tree_node(
  w : Writer,
  node : @types.TreeNode,
) -> Unit raise @types.MlsError {
  match node {
    Leaf(leaf) => {
      w.write_u8(b'\x01')
      encode_leaf_node(w, leaf)
    }
    Parent(parent) => {
      w.write_u8(b'\x02')
      encode_parent_node(w, parent)
    }
  }
}

///|
pub fn decode_tree_node(r : Reader) -> @types.TreeNode raise @types.MlsError {
  match r.read_u8() {
    b'\x01' => Leaf(decode_leaf_node(r))
    b'\x02' => Parent(decode_parent_node(r))
    other => raise @types.MlsError("invalid tree node_type: \{other.to_int()}")
  }
}

///|
pub fn encode_ratchet_tree(
  nodes : Array[@types.TreeNode?],
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  w.write_vl_vec(sub => {
    for opt in nodes {
      sub.write_optional(opt, encode_tree_node)
    }
  })
  w.to_bytes()
}

///|
pub fn decode_ratchet_tree(
  data : Bytes,
) -> Array[@types.TreeNode?] raise @types.MlsError {
  let r = Reader::new(data)
  let nodes = r.read_vl_vec(sub => sub.read_optional(decode_tree_node))
  r.ensure_eof()
  nodes
}

///|
pub fn encode_hpke_ciphertext(
  w : Writer,
  ct : @types.HPKECiphertext,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(ct.kem_output)
  w.write_vlbytes(ct.ciphertext)
}

///|
pub fn decode_hpke_ciphertext(
  r : Reader,
) -> @types.HPKECiphertext raise @types.MlsError {
  let kem_output = r.read_vlbytes()
  let ciphertext = r.read_vlbytes()
  { kem_output, ciphertext, }
}

///|
pub fn encode_key_package_tbs(
  kp : @types.KeyPackage,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  w.write_u16(kp.version)
  w.write_u16(kp.cipher_suite)
  w.write_vlbytes(kp.init_key)
  encode_leaf_node(w, kp.leaf_node)
  encode_extensions(w, kp.extensions)
  w.to_bytes()
}

///|
pub fn encode_key_package(
  w : Writer,
  kp : @types.KeyPackage,
) -> Unit raise @types.MlsError {
  w.write_u16(kp.version)
  w.write_u16(kp.cipher_suite)
  w.write_vlbytes(kp.init_key)
  encode_leaf_node(w, kp.leaf_node)
  encode_extensions(w, kp.extensions)
  w.write_vlbytes(kp.signature)
}

///|
pub fn decode_key_package(
  r : Reader,
) -> @types.KeyPackage raise @types.MlsError {
  let version = r.read_u16()
  let cipher_suite = r.read_u16()
  let init_key = r.read_vlbytes()
  let leaf_node = decode_leaf_node(r)
  let extensions = decode_extensions(r)
  let signature = r.read_vlbytes()
  { version, cipher_suite, init_key, leaf_node, extensions, signature, }
}

///|
pub fn encode_group_context(
  w : Writer,
  ctx : @types.GroupContext,
) -> Unit raise @types.MlsError {
  w.write_u16(ctx.version)
  w.write_u16(ctx.cipher_suite)
  w.write_vlbytes(ctx.group_id)
  w.write_u64(ctx.epoch)
  w.write_vlbytes(ctx.tree_hash)
  w.write_vlbytes(ctx.confirmed_transcript_hash)
  encode_extensions(w, ctx.extensions)
}

///|
pub fn encode_group_context_bytes(
  ctx : @types.GroupContext,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  encode_group_context(w, ctx)
  w.to_bytes()
}

///|
pub fn decode_group_context(
  r : Reader,
) -> @types.GroupContext raise @types.MlsError {
  let version = r.read_u16()
  let cipher_suite = r.read_u16()
  let group_id = r.read_vlbytes()
  let epoch = r.read_u64()
  let tree_hash = r.read_vlbytes()
  let confirmed_transcript_hash = r.read_vlbytes()
  let extensions = decode_extensions(r)
  {
    version,
    cipher_suite,
    group_id,
    epoch,
    tree_hash,
    confirmed_transcript_hash,
    extensions,
  }
}

///|
pub fn encode_psk_id(
  w : Writer,
  id : @types.PreSharedKeyID,
) -> Unit raise @types.MlsError {
  match id.psk {
    External(psk_id) => {
      w.write_u8(b'\x01')
      w.write_vlbytes(psk_id)
    }
    Resumption(usage, group_id, epoch) => {
      w.write_u8(b'\x02')
      w.write_u8(usage.to_byte())
      w.write_vlbytes(group_id)
      w.write_u64(epoch)
    }
  }
  w.write_vlbytes(id.psk_nonce)
}

///|
pub fn decode_psk_id(r : Reader) -> @types.PreSharedKeyID raise @types.MlsError {
  let psk : @types.PskId = match r.read_u8() {
    b'\x01' => External(r.read_vlbytes())
    b'\x02' => {
      let usage = r.read_u8().to_uint()
      let group_id = r.read_vlbytes()
      let epoch = r.read_u64()
      Resumption(usage, group_id, epoch)
    }
    other => raise @types.MlsError("invalid psktype: \{other.to_int()}")
  }
  let psk_nonce = r.read_vlbytes()
  { psk, psk_nonce, }
}

///|
pub fn encode_proposal(
  w : Writer,
  prop : @types.Proposal,
) -> Unit raise @types.MlsError {
  match prop {
    Add(kp) => {
      w.write_u16(1U)
      encode_key_package(w, kp)
    }
    Update(leaf) => {
      w.write_u16(2U)
      encode_leaf_node(w, leaf)
    }
    Remove(removed) => {
      w.write_u16(3U)
      w.write_u32(removed)
    }
    PreSharedKey(psk_id) => {
      w.write_u16(4U)
      encode_psk_id(w, psk_id)
    }
    ReInit(group_id, version, cipher_suite, extensions) => {
      w.write_u16(5U)
      w.write_vlbytes(group_id)
      w.write_u16(version)
      w.write_u16(cipher_suite)
      encode_extensions(w, extensions)
    }
    ExternalInit(kem_output) => {
      w.write_u16(6U)
      w.write_vlbytes(kem_output)
    }
    GroupContextExtensions(extensions) => {
      w.write_u16(7U)
      encode_extensions(w, extensions)
    }
    Custom(ptype, body) => {
      w.write_u16(ptype)
      w.write_raw(body)
    }
  }
}

///|
pub fn decode_proposal(r : Reader) -> @types.Proposal raise @types.MlsError {
  match r.read_u16() {
    1U => Add(decode_key_package(r))
    2U => Update(decode_leaf_node(r))
    3U => Remove(r.read_u32())
    4U => PreSharedKey(decode_psk_id(r))
    5U => {
      let group_id = r.read_vlbytes()
      let version = r.read_u16()
      let cipher_suite = r.read_u16()
      let extensions = decode_extensions(r)
      ReInit(group_id, version, cipher_suite, extensions)
    }
    6U => ExternalInit(r.read_vlbytes())
    7U => GroupContextExtensions(decode_extensions(r))
    other => raise @types.MlsError("unsupported proposal type: \{other}")
  }
}

///|
pub fn encode_proposal_or_ref(
  w : Writer,
  item : @types.ProposalOrRef,
) -> Unit raise @types.MlsError {
  match item {
    Proposal(p) => {
      w.write_u8(b'\x01')
      encode_proposal(w, p)
    }
    Reference(ref_bytes) => {
      w.write_u8(b'\x02')
      w.write_vlbytes(ref_bytes)
    }
  }
}

///|
pub fn decode_proposal_or_ref(
  r : Reader,
) -> @types.ProposalOrRef raise @types.MlsError {
  match r.read_u8() {
    b'\x01' => Proposal(decode_proposal(r))
    b'\x02' => Reference(r.read_vlbytes())
    other =>
      raise @types.MlsError("invalid ProposalOrRef type: \{other.to_int()}")
  }
}

///|
pub fn encode_update_path_node(
  w : Writer,
  node : @types.UpdatePathNode,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(node.encryption_key)
  w.write_vl_vec(sub => {
    for ct in node.encrypted_path_secret {
      encode_hpke_ciphertext(sub, ct)
    }
  })
}

///|
pub fn decode_update_path_node(
  r : Reader,
) -> @types.UpdatePathNode raise @types.MlsError {
  let encryption_key = r.read_vlbytes()
  let encrypted_path_secret = r.read_vl_vec(decode_hpke_ciphertext)
  { encryption_key, encrypted_path_secret, }
}

///|
pub fn encode_update_path(
  w : Writer,
  path : @types.UpdatePath,
) -> Unit raise @types.MlsError {
  encode_leaf_node(w, path.leaf_node)
  w.write_vl_vec(sub => {
    for n in path.nodes {
      encode_update_path_node(sub, n)
    }
  })
}

///|
pub fn decode_update_path(
  r : Reader,
) -> @types.UpdatePath raise @types.MlsError {
  let leaf_node = decode_leaf_node(r)
  let nodes = r.read_vl_vec(decode_update_path_node)
  { leaf_node, nodes, }
}

///|
pub fn encode_commit(
  w : Writer,
  commit : @types.Commit,
) -> Unit raise @types.MlsError {
  w.write_vl_vec(sub => {
    for item in commit.proposals {
      encode_proposal_or_ref(sub, item)
    }
  })
  w.write_optional(commit.path, encode_update_path)
}

///|
pub fn decode_commit(r : Reader) -> @types.Commit raise @types.MlsError {
  let proposals = r.read_vl_vec(decode_proposal_or_ref)
  let path = r.read_optional(decode_update_path)
  { proposals, path, }
}

///|
pub fn encode_sender(w : Writer, sender : @types.Sender) -> Unit {
  match sender {
    Member(leaf_idx) => {
      w.write_u8(b'\x01')
      w.write_u32(leaf_idx)
    }
    External(sender_idx) => {
      w.write_u8(b'\x02')
      w.write_u32(sender_idx)
    }
    NewMemberProposal => w.write_u8(b'\x03')
    NewMemberCommit => w.write_u8(b'\x04')
  }
}

///|
pub fn decode_sender(r : Reader) -> @types.Sender raise @types.MlsError {
  match r.read_u8() {
    b'\x01' => Member(r.read_u32())
    b'\x02' => External(r.read_u32())
    b'\x03' => NewMemberProposal
    b'\x04' => NewMemberCommit
    other => raise @types.MlsError("invalid sender_type: \{other.to_int()}")
  }
}

///|
pub fn encode_framed_content_body(
  w : Writer,
  body : @types.FramedContentBody,
) -> Unit raise @types.MlsError {
  match body {
    Application(data) => w.write_vlbytes(data)
    Proposal(prop) => encode_proposal(w, prop)
    Commit(commit) => encode_commit(w, commit)
  }
}

///|
pub fn decode_framed_content_body(
  r : Reader,
  ct : @types.ContentType,
) -> @types.FramedContentBody raise @types.MlsError {
  match ct {
    Application => Application(r.read_vlbytes())
    Proposal => Proposal(decode_proposal(r))
    Commit => Commit(decode_commit(r))
  }
}

///|
pub fn encode_framed_content(
  w : Writer,
  fc : @types.FramedContent,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(fc.group_id)
  w.write_u64(fc.epoch)
  encode_sender(w, fc.sender)
  w.write_vlbytes(fc.authenticated_data)
  w.write_u8(fc.body.content_type().to_u8())
  encode_framed_content_body(w, fc.body)
}

///|
pub fn decode_framed_content(
  r : Reader,
) -> @types.FramedContent raise @types.MlsError {
  let group_id = r.read_vlbytes()
  let epoch = r.read_u64()
  let sender = decode_sender(r)
  let authenticated_data = r.read_vlbytes()
  let ct = @types.ContentType::from_u8(r.read_u8())
  let body = decode_framed_content_body(r, ct)
  { group_id, epoch, sender, authenticated_data, body, }
}

///|
pub fn encode_framed_content_auth_data(
  w : Writer,
  auth : @types.FramedContentAuthData,
  ct : @types.ContentType,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(auth.signature)
  match ct {
    Commit =>
      match auth.confirmation_tag {
        Some(tag) => w.write_vlbytes(tag)
        None =>
          raise @types.MlsError("commit auth data missing confirmation_tag")
      }
    Application | Proposal => ()
  }
}

///|
pub fn decode_framed_content_auth_data(
  r : Reader,
  ct : @types.ContentType,
) -> @types.FramedContentAuthData raise @types.MlsError {
  let signature = r.read_vlbytes()
  let confirmation_tag : Bytes? = match ct {
    Commit => Some(r.read_vlbytes())
    Application | Proposal => None
  }
  { signature, confirmation_tag, }
}

///|
/// RFC 9420 §6.1 FramedContentTBS.
pub fn encode_framed_content_tbs(
  wire_format : @types.WireFormat,
  content : @types.FramedContent,
  context : @types.GroupContext?,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  w.write_u16(@types.PROTOCOL_VERSION_MLS10)
  w.write_u16(wire_format.to_u16())
  encode_framed_content(w, content)
  match content.sender {
    Member(_) | NewMemberCommit =>
      match context {
        Some(ctx) => encode_group_context(w, ctx)
        None =>
          raise @types.MlsError(
            "GroupContext required for Member/NewMemberCommit FramedContentTBS",
          )
      }
    External(_) | NewMemberProposal => ()
  }
  w.to_bytes()
}

///|
pub fn encode_authenticated_content(
  w : Writer,
  ac : @types.AuthenticatedContent,
) -> Unit raise @types.MlsError {
  w.write_u16(ac.wire_format.to_u16())
  encode_framed_content(w, ac.content)
  encode_framed_content_auth_data(w, ac.auth, ac.content.body.content_type())
}

///|
pub fn decode_authenticated_content(
  r : Reader,
) -> @types.AuthenticatedContent raise @types.MlsError {
  let wire_format = @types.WireFormat::from_u16(r.read_u16())
  let content = decode_framed_content(r)
  let auth = decode_framed_content_auth_data(r, content.body.content_type())
  { wire_format, content, auth, }
}

///|
pub fn encode_public_message(
  w : Writer,
  msg : @types.PublicMessage,
) -> Unit raise @types.MlsError {
  encode_framed_content(w, msg.content)
  encode_framed_content_auth_data(w, msg.auth, msg.content.body.content_type())
  match msg.content.sender {
    Member(_) =>
      match msg.membership_tag {
        Some(tag) => w.write_vlbytes(tag)
        None =>
          raise @types.MlsError("Member PublicMessage missing membership_tag")
      }
    External(_) | NewMemberProposal | NewMemberCommit => ()
  }
}

///|
pub fn decode_public_message(
  r : Reader,
) -> @types.PublicMessage raise @types.MlsError {
  let content = decode_framed_content(r)
  let auth = decode_framed_content_auth_data(r, content.body.content_type())
  let membership_tag : Bytes? = match content.sender {
    Member(_) => Some(r.read_vlbytes())
    External(_) | NewMemberProposal | NewMemberCommit => None
  }
  { content, auth, membership_tag, }
}

///|
pub fn encode_private_message(
  w : Writer,
  msg : @types.PrivateMessage,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(msg.group_id)
  w.write_u64(msg.epoch)
  w.write_u8(msg.content_type.to_u8())
  w.write_vlbytes(msg.authenticated_data)
  w.write_vlbytes(msg.encrypted_sender_data)
  w.write_vlbytes(msg.ciphertext)
}

///|
pub fn decode_private_message(
  r : Reader,
) -> @types.PrivateMessage raise @types.MlsError {
  let group_id = r.read_vlbytes()
  let epoch = r.read_u64()
  let content_type = @types.ContentType::from_u8(r.read_u8())
  let authenticated_data = r.read_vlbytes()
  let encrypted_sender_data = r.read_vlbytes()
  let ciphertext = r.read_vlbytes()
  {
    group_id,
    epoch,
    content_type,
    authenticated_data,
    encrypted_sender_data,
    ciphertext,
  }
}

///|
pub fn encode_sender_data(
  sd : @types.SenderData,
) -> Bytes raise @types.MlsError {
  if sd.reuse_guard.length() != 4 {
    raise @types.MlsError("reuse_guard must be exactly 4 bytes")
  }
  let w = Writer::new()
  w.write_u32(sd.leaf_index)
  w.write_u32(sd.generation)
  w.write_raw(sd.reuse_guard)
  w.to_bytes()
}

///|
pub fn decode_sender_data(
  data : Bytes,
) -> @types.SenderData raise @types.MlsError {
  let r = Reader::new(data)
  let leaf_index = r.read_u32()
  let generation = r.read_u32()
  let reuse_guard = r.read_fixed(4)
  r.ensure_eof()
  { leaf_index, generation, reuse_guard, }
}

///|
pub fn encode_group_info_tbs(
  gi : @types.GroupInfo,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  encode_group_context(w, gi.group_context)
  encode_extensions(w, gi.extensions)
  w.write_vlbytes(gi.confirmation_tag)
  w.write_u32(gi.signer)
  w.to_bytes()
}

///|
pub fn encode_group_info(
  w : Writer,
  gi : @types.GroupInfo,
) -> Unit raise @types.MlsError {
  encode_group_context(w, gi.group_context)
  encode_extensions(w, gi.extensions)
  w.write_vlbytes(gi.confirmation_tag)
  w.write_u32(gi.signer)
  w.write_vlbytes(gi.signature)
}

///|
pub fn decode_group_info(r : Reader) -> @types.GroupInfo raise @types.MlsError {
  let group_context = decode_group_context(r)
  let extensions = decode_extensions(r)
  let confirmation_tag = r.read_vlbytes()
  let signer = r.read_u32()
  let signature = r.read_vlbytes()
  { group_context, extensions, confirmation_tag, signer, signature, }
}

///|
pub fn encode_group_secrets(
  gs : @types.GroupSecrets,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  w.write_vlbytes(gs.joiner_secret)
  w.write_optional(gs.path_secret, (sub, ps) => sub.write_vlbytes(ps))
  w.write_vl_vec(sub => {
    for psk in gs.psks {
      encode_psk_id(sub, psk)
    }
  })
  w.to_bytes()
}

///|
pub fn decode_group_secrets(
  data : Bytes,
) -> @types.GroupSecrets raise @types.MlsError {
  let r = Reader::new(data)
  let joiner_secret = r.read_vlbytes()
  let path_secret = r.read_optional(sub => sub.read_vlbytes())
  let psks = r.read_vl_vec(decode_psk_id)
  r.ensure_eof()
  { joiner_secret, path_secret, psks, }
}

///|
pub fn encode_encrypted_group_secrets(
  w : Writer,
  egs : @types.EncryptedGroupSecrets,
) -> Unit raise @types.MlsError {
  w.write_vlbytes(egs.new_member)
  encode_hpke_ciphertext(w, egs.encrypted_group_secrets)
}

///|
pub fn decode_encrypted_group_secrets(
  r : Reader,
) -> @types.EncryptedGroupSecrets raise @types.MlsError {
  let new_member = r.read_vlbytes()
  let encrypted_group_secrets = decode_hpke_ciphertext(r)
  { new_member, encrypted_group_secrets, }
}

///|
pub fn encode_welcome(
  w : Writer,
  welcome : @types.Welcome,
) -> Unit raise @types.MlsError {
  w.write_u16(welcome.cipher_suite)
  w.write_vl_vec(sub => {
    for egs in welcome.secrets {
      encode_encrypted_group_secrets(sub, egs)
    }
  })
  w.write_vlbytes(welcome.encrypted_group_info)
}

///|
pub fn decode_welcome(r : Reader) -> @types.Welcome raise @types.MlsError {
  let cipher_suite = r.read_u16()
  let secrets = r.read_vl_vec(decode_encrypted_group_secrets)
  let encrypted_group_info = r.read_vlbytes()
  { cipher_suite, secrets, encrypted_group_info, }
}

///|
pub fn encode_mls_message(
  msg : @types.MLSMessage,
) -> Bytes raise @types.MlsError {
  let w = Writer::new()
  w.write_u16(@types.PROTOCOL_VERSION_MLS10)
  w.write_u16(msg.wire_format().to_u16())
  match msg {
    PublicMessage(pm) => encode_public_message(w, pm)
    PrivateMessage(pm) => encode_private_message(w, pm)
    Welcome(wel) => encode_welcome(w, wel)
    GroupInfo(gi) => encode_group_info(w, gi)
    KeyPackage(kp) => encode_key_package(w, kp)
  }
  w.to_bytes()
}

///|
pub fn decode_mls_message(
  data : Bytes,
) -> @types.MLSMessage raise @types.MlsError {
  let r = Reader::new(data)
  let version = r.read_u16()
  if version != @types.PROTOCOL_VERSION_MLS10 {
    raise @types.MlsError("unsupported MLS protocol version: \{version}")
  }
  let wf = @types.WireFormat::from_u16(r.read_u16())
  let msg : @types.MLSMessage = match wf {
    PublicMessage => PublicMessage(decode_public_message(r))
    PrivateMessage => PrivateMessage(decode_private_message(r))
    Welcome => Welcome(decode_welcome(r))
    GroupInfo => GroupInfo(decode_group_info(r))
    KeyPackage => KeyPackage(decode_key_package(r))
  }
  r.ensure_eof()
  msg
}
