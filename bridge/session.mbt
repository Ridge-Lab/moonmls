///|
/// Interactive host session & wire-inspection bridge for Node CLI, Browser Wasm Studio,
/// security fault-injection tests, and benchmarks.

///|
pub struct SessionHandle {
  group : @moonmls.Group
  identity : String
}

///|
fn suite_from_int(id : Int32) -> @types.CipherSuite raise @types.MlsError {
  @types.CipherSuite::from_u16(id.reinterpret_as_uint())
}

///|
fn bytes_to_str_lossy(b : Bytes) -> String {
  let buf = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    let c = b[i].to_int()
    if c >= 32 && c <= 126 {
      buf.write_char(c.unsafe_to_char())
    } else {
      buf.write_char('?')
    }
  }
  buf.to_string()
}

///|
#export_name("session_create")
pub fn session_create(
  suite_id : Int32,
  group_id : String,
  identity : String,
  seed_hex : String,
) -> SessionHandle {
  let suite = suite_from_int(suite_id) catch { e => abort(explain(e)) }
  let seed = @codec.hex_decode(seed_hex) catch { e => abort(explain(e)) }
  let group = @moonmls.Group::create(
    suite,
    @codec.ascii_bytes(group_id),
    @codec.ascii_bytes(identity),
    seed,
  ) catch {
    e => abort(explain(e))
  }
  { group, identity, }
}

///|
/// Generate a KeyPackage bundle and return JSON with hex wire KeyPackage & private keys.
#export_name("gen_key_package_json")
pub fn gen_key_package_json(
  suite_id : Int32,
  identity : String,
  seed_hex : String,
) -> String {
  try {
    let suite = suite_from_int(suite_id)
    let seed = @codec.hex_decode(seed_hex)
    let bundle = @moonmls.generate_key_package(
      suite,
      @codec.ascii_bytes(identity),
      seed,
    )
    let kp_bytes = bundle.encode_message()
    (
      {
        "ok": true,
        "identity": identity,
        "cipher_suite": suite_id,
        "key_package_hex": @codec.hex_encode(kp_bytes),
        "key_package_ref_hex": @codec.hex_encode(
          @moonmls.key_package_ref(suite, bundle.key_package),
        ),
        "init_priv_hex": @codec.hex_encode(bundle.init_priv),
        "encryption_priv_hex": @codec.hex_encode(bundle.encryption_priv),
        "signature_priv_hex": @codec.hex_encode(bundle.signature_priv),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_commit_add")
pub fn session_commit_add(
  handle : SessionHandle,
  kp_hex : String,
  seed_hex : String,
) -> String {
  try {
    let kp = match @codec.decode_mls_message(@codec.hex_decode(kp_hex)) {
      KeyPackage(k) => k
      _ => raise @types.MlsError("expected KeyPackage MLSMessage")
    }
    let seed = @codec.hex_decode(seed_hex)
    let res = handle.group.commit(inline_proposals=[Add(kp)], seed, seed)
    let commit_hex = @codec.hex_encode(
      @codec.encode_mls_message(res.commit_message),
    )
    let welcome_hex = match res.welcome {
      Some(w) => @codec.hex_encode(@codec.encode_mls_message(w))
      None => ""
    }
    let gi_hex = @codec.hex_encode(
      @codec.encode_mls_message(@types.MLSMessage::GroupInfo(res.group_info)),
    )
    (
      {
        "ok": true,
        "epoch": handle.group.epoch().to_double(),
        "commit_hex": commit_hex,
        "welcome_hex": welcome_hex,
        "group_info_hex": gi_hex,
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_commit_update")
pub fn session_commit_update(
  handle : SessionHandle,
  seed_hex : String,
) -> String {
  try {
    let seed = @codec.hex_decode(seed_hex)
    let res = handle.group.commit(seed, seed, force_path=true)
    let commit_hex = @codec.hex_encode(
      @codec.encode_mls_message(res.commit_message),
    )
    let gi_hex = @codec.hex_encode(
      @codec.encode_mls_message(@types.MLSMessage::GroupInfo(res.group_info)),
    )
    (
      {
        "ok": true,
        "epoch": handle.group.epoch().to_double(),
        "commit_hex": commit_hex,
        "group_info_hex": gi_hex,
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_commit_remove")
pub fn session_commit_remove(
  handle : SessionHandle,
  target_leaf : Int32,
  seed_hex : String,
) -> String {
  try {
    let seed = @codec.hex_decode(seed_hex)
    let res = handle.group.commit(
      inline_proposals=[Remove(target_leaf.reinterpret_as_uint())],
      seed,
      seed,
    )
    let commit_hex = @codec.hex_encode(
      @codec.encode_mls_message(res.commit_message),
    )
    let gi_hex = @codec.hex_encode(
      @codec.encode_mls_message(@types.MLSMessage::GroupInfo(res.group_info)),
    )
    (
      {
        "ok": true,
        "epoch": handle.group.epoch().to_double(),
        "commit_hex": commit_hex,
        "group_info_hex": gi_hex,
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_join_welcome")
pub fn session_join_welcome(
  welcome_hex : String,
  bundle_json : String,
) -> SessionHandle {
  let obj = get_obj(@json.parse(bundle_json)) catch { e => abort(explain(e)) }
  let identity = get_str(obj, "identity") catch { e => abort(explain(e)) }
  let kp_hex = get_str(obj, "key_package_hex") catch { e => abort(explain(e)) }
  let kp = match
    (@codec.decode_mls_message(
      @codec.hex_decode(kp_hex) catch {
        e => abort(explain(e))
      },
    ) catch {
      e => abort(explain(e))
    }) {
    KeyPackage(k) => k
    _ => abort("expected KeyPackage MLSMessage")
  }
  let bundle : @moonmls.KeyPackageBundle = {
    key_package: kp,
    init_priv: get_hex(obj, "init_priv_hex") catch {
      e => abort(explain(e))
    },
    encryption_priv: get_hex(obj, "encryption_priv_hex") catch {
      e => abort(explain(e))
    },
    signature_priv: get_hex(obj, "signature_priv_hex") catch {
      e => abort(explain(e))
    },
  }
  let welcome_msg = @codec.decode_mls_message(
    @codec.hex_decode(welcome_hex) catch {
      e => abort(explain(e))
    },
  ) catch {
    e => abort(explain(e))
  }
  let group = @moonmls.Group::join_from_welcome(welcome_msg, bundle) catch {
    e => abort(explain(e))
  }
  { group, identity, }
}

///|
#export_name("session_join_external")
pub fn session_join_external(
  group_info_hex : String,
  identity : String,
  seed_hex : String,
) -> (SessionHandle, String) {
  let gi = match
    (@codec.decode_mls_message(
      @codec.hex_decode(group_info_hex) catch {
        e => abort(explain(e))
      },
    ) catch {
      e => abort(explain(e))
    }) {
    GroupInfo(g) => g
    _ => abort("expected GroupInfo MLSMessage")
  }
  let seed = @codec.hex_decode(seed_hex) catch { e => abort(explain(e)) }
  let (group, ext_commit) = @moonmls.Group::join_external(
    gi,
    @codec.ascii_bytes(identity),
    seed,
    seed,
    seed,
  ) catch {
    e => abort(explain(e))
  }
  let commit_hex = @codec.hex_encode(
    @codec.encode_mls_message(ext_commit) catch {
      e => abort(explain(e))
    },
  )
  ({ group, identity, }, commit_hex)
}

///|
#export_name("session_propose_add_encrypted")
pub fn session_propose_add_encrypted(
  handle : SessionHandle,
  kp_hex : String,
  reuse_guard_hex : String,
) -> String {
  try {
    let kp = match @codec.decode_mls_message(@codec.hex_decode(kp_hex)) {
      KeyPackage(k) => k
      _ => raise @types.MlsError("expected KeyPackage MLSMessage")
    }
    let rg = @codec.hex_decode(reuse_guard_hex)
    let (msg, pref) = handle.group.propose(
      Add(kp),
      reuse_guard=rg,
      encrypted=true,
    )
    (
      {
        "ok": true,
        "proposal_hex": @codec.hex_encode(@codec.encode_mls_message(msg)),
        "proposal_ref_hex": @codec.hex_encode(pref),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_stage_proposal")
pub fn session_stage_proposal(
  handle : SessionHandle,
  proposal_hex : String,
) -> String {
  try {
    let msg = @codec.decode_mls_message(@codec.hex_decode(proposal_hex))
    let pref = handle.group.stage_proposal(msg)
    ({ "ok": true, "proposal_ref_hex": @codec.hex_encode(pref) } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_commit_staged_encrypted")
pub fn session_commit_staged_encrypted(
  handle : SessionHandle,
  seed_hex : String,
  reuse_guard_hex : String,
) -> String {
  try {
    let seed = @codec.hex_decode(seed_hex)
    let rg = @codec.hex_decode(reuse_guard_hex)
    let res = handle.group.commit(
      include_staged=true,
      seed,
      seed,
      reuse_guard=rg,
      encrypted=true,
    )
    let commit_hex = @codec.hex_encode(
      @codec.encode_mls_message(res.commit_message),
    )
    let welcome_hex = match res.welcome {
      Some(w) => @codec.hex_encode(@codec.encode_mls_message(w))
      None => ""
    }
    let gi_hex = @codec.hex_encode(
      @codec.encode_mls_message(@types.MLSMessage::GroupInfo(res.group_info)),
    )
    (
      {
        "ok": true,
        "epoch": handle.group.epoch().to_double(),
        "commit_hex": commit_hex,
        "welcome_hex": welcome_hex,
        "group_info_hex": gi_hex,
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_process_commit")
pub fn session_process_commit(
  handle : SessionHandle,
  commit_hex : String,
) -> String {
  try {
    let msg = @codec.decode_mls_message(@codec.hex_decode(commit_hex))
    handle.group.process_commit(msg)
    (
      {
        "ok": true,
        "epoch": handle.group.epoch().to_double(),
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_encrypt")
pub fn session_encrypt(
  handle : SessionHandle,
  plaintext_utf8 : String,
  aad_utf8 : String,
  reuse_guard_hex : String,
) -> String {
  try {
    let rg = @codec.hex_decode(reuse_guard_hex)
    let msg = handle.group.encrypt_application(
      @codec.ascii_bytes(plaintext_utf8),
      authenticated_data=@codec.ascii_bytes(aad_utf8),
      reuse_guard=rg,
      padding_len=8,
    )
    let wire = @codec.encode_mls_message(msg)
    (
      {
        "ok": true,
        "wire_hex": @codec.hex_encode(wire),
        "wire_bytes": wire.length(),
        "epoch": handle.group.epoch().to_double(),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_decrypt")
pub fn session_decrypt(handle : SessionHandle, wire_hex : String) -> String {
  try {
    let msg = @codec.decode_mls_message(@codec.hex_decode(wire_hex))
    let dec = handle.group.decrypt_application(msg)
    (
      {
        "ok": true,
        "sender_leaf": dec.sender_leaf.reinterpret_as_int(),
        "generation": dec.generation.reinterpret_as_int(),
        "authenticated_data": bytes_to_str_lossy(dec.authenticated_data),
        "plaintext": bytes_to_str_lossy(dec.plaintext),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("session_export_secret")
pub fn session_export_secret(
  handle : SessionHandle,
  label : String,
  context : String,
  length : Int32,
) -> String {
  try {
    let sec = handle.group.export_secret(
      label,
      @codec.ascii_bytes(context),
      length,
    )
    ({ "ok": true, "secret_hex": @codec.hex_encode(sec) } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
/// Return a complete JSON snapshot of the group's state and LBBT Ratchet Tree
/// for the interactive Browser Wasm Studio and CLI inspector.
#export_name("session_inspect")
pub fn session_inspect(handle : SessionHandle) -> String {
  try {
    let nodes = handle.group.tree_snapshot()
    let tree_json : Array[Json] = []
    for i = 0; i < nodes.length(); i = i + 1 {
      let idx = i.reinterpret_as_uint()
      let item : Json = match nodes[i] {
        None =>
          {
            "node": i,
            "kind": "blank",
            "level": @treemath.level(idx).reinterpret_as_int(),
          }
        Some(Leaf(l)) => {
          let cred_name = match l.credential {
            Basic(b) => bytes_to_str_lossy(b)
            X509(_) => "x509"
          }
          let src = match l.leaf_node_source {
            KeyPackage(_) => "key_package"
            Update => "update"
            Commit(_) => "commit"
          }
          {
            "node": i,
            "leaf": i / 2,
            "kind": "leaf",
            "level": 0,
            "identity": cred_name,
            "source": src,
            "encryption_key_prefix": @codec.hex_encode(
              @crypto.slice_bytes(l.encryption_key, 0, 6),
            ),
          }
        }
        Some(Parent(p)) =>
          {
            "node": i,
            "kind": "parent",
            "level": @treemath.level(idx).reinterpret_as_int(),
            "encryption_key_prefix": @codec.hex_encode(
              @crypto.slice_bytes(p.encryption_key, 0, 6),
            ),
            "parent_hash_prefix": if p.parent_hash.length() >= 6 {
              @codec.hex_encode(@crypto.slice_bytes(p.parent_hash, 0, 6))
            } else {
              ""
            },
            "unmerged_leaves": Json::array(
              p.unmerged_leaves.map(u => Json::number(u.to_double())),
            ),
          }
      }
      tree_json.push(item)
    }
    let members_json : Array[Json] = []
    for item in handle.group.members() {
      let (li, id) = item
      members_json.push({
        "leaf": li.reinterpret_as_int(),
        "identity": bytes_to_str_lossy(id),
      })
    }
    let fs = handle.group.forward_secrecy_audit()
    (
      {
        "ok": true,
        "identity": handle.identity,
        "leaf_index": handle.group.leaf_index().reinterpret_as_int(),
        "cipher_suite": handle.group.suite().to_u16().reinterpret_as_int(),
        "group_id": bytes_to_str_lossy(handle.group.group_id()),
        "epoch": handle.group.epoch().to_double(),
        "member_count": handle.group.member_count(),
        "members": Json::array(members_json),
        "tree_hash": @codec.hex_encode(handle.group.tree_hash()),
        "epoch_authenticator": @codec.hex_encode(
          handle.group.epoch_authenticator(),
        ),
        "ratchet_tree_bytes": handle.group.export_ratchet_tree().length(),
        "forward_secrecy": {
          "epoch_root_secrets_retained": false,
          "secret_tree_root_present": fs.secret_tree_root_present,
          "retained_tree_node_secrets": fs.retained_tree_node_secrets,
          "out_of_order_cached_keys": fs.out_of_order_cached_keys,
          "pending_update_privs_count": fs.pending_update_privs_count,
          "retained_resumption_psks_count": fs.retained_resumption_psks_count,
        },
        "nodes": Json::array(tree_json),
      } : Json).stringify()
  } catch {
    e => err_json(explain(e))
  }
}

///|
/// Return a JSON Forward Secrecy audit snapshot for a live group handle.
#export_name("session_fs_audit")
pub fn session_fs_audit(handle : SessionHandle) -> String {
  let fs = handle.group.forward_secrecy_audit()
  (
    {
      "ok": true,
      "epoch": fs.epoch.to_double(),
      "epoch_root_secrets_retained": false,
      "secret_tree_root_present": fs.secret_tree_root_present,
      "retained_tree_node_secrets": fs.retained_tree_node_secrets,
      "out_of_order_cached_keys": fs.out_of_order_cached_keys,
      "pending_update_privs_count": fs.pending_update_privs_count,
      "retained_resumption_psks_count": fs.retained_resumption_psks_count,
    } : Json).stringify()
}

///|
/// Decode any RFC 9420 MLSMessage hex string and return human-readable JSON summary.
#export_name("inspect_mls_message")
pub fn inspect_mls_message(wire_hex : String) -> String {
  try {
    let raw = @codec.hex_decode(wire_hex)
    let msg = @codec.decode_mls_message(raw)
    let summary : Json = match msg {
      PublicMessage(pm) =>
        {
          "ok": true,
          "wire_format": "mls_public_message",
          "bytes": raw.length(),
          "group_id": bytes_to_str_lossy(pm.content.group_id),
          "epoch": pm.content.epoch.to_double(),
          "content_type": match pm.content.body {
            Application(_) => "application"
            Proposal(_) => "proposal"
            Commit(_) => "commit"
          },
          "has_membership_tag": pm.membership_tag is Some(_),
        }
      PrivateMessage(pm) =>
        {
          "ok": true,
          "wire_format": "mls_private_message",
          "bytes": raw.length(),
          "group_id": bytes_to_str_lossy(pm.group_id),
          "epoch": pm.epoch.to_double(),
          "content_type": match pm.content_type {
            Application => "application"
            Proposal => "proposal"
            Commit => "commit"
          },
          "encrypted_sender_data_bytes": pm.encrypted_sender_data.length(),
          "ciphertext_bytes": pm.ciphertext.length(),
        }
      Welcome(w) =>
        {
          "ok": true,
          "wire_format": "mls_welcome",
          "bytes": raw.length(),
          "cipher_suite": w.cipher_suite.reinterpret_as_int(),
          "recipient_count": w.secrets.length(),
          "encrypted_group_info_bytes": w.encrypted_group_info.length(),
        }
      GroupInfo(gi) =>
        {
          "ok": true,
          "wire_format": "mls_group_info",
          "bytes": raw.length(),
          "cipher_suite": gi.group_context.cipher_suite.reinterpret_as_int(),
          "group_id": bytes_to_str_lossy(gi.group_context.group_id),
          "epoch": gi.group_context.epoch.to_double(),
          "signer": gi.signer.reinterpret_as_int(),
          "extension_count": gi.extensions.length(),
        }
      KeyPackage(kp) =>
        {
          "ok": true,
          "wire_format": "mls_key_package",
          "bytes": raw.length(),
          "cipher_suite": kp.cipher_suite.reinterpret_as_int(),
          "identity": match kp.leaf_node.credential {
            Basic(b) => bytes_to_str_lossy(b)
            X509(_) => "x509"
          },
        }
    }
    summary.stringify()
  } catch {
    e => err_json(explain(e))
  }
}
