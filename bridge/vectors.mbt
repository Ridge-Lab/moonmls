///|
/// JSON helpers & Official IETF RFC 9420 test-vector verification bridge.
/// Every verification runs 100% in pure MoonBit; JS/Node only streams JSON files.

///|
fn ok_json(detail : String) -> String {
  ({ "ok": true, "detail": detail } : Json).stringify()
}

///|
fn err_json(msg : String) -> String {
  ({ "ok": false, "error": msg } : Json).stringify()
}

///|
fn explain(e : Error) -> String {
  match e {
    @types.MlsError(m) => m
    _ => e.to_string()
  }
}

///|
fn get_obj(j : Json) -> Map[String, Json] raise @types.MlsError {
  match j {
    Object(m) => m
    _ => raise @types.MlsError("expected JSON object")
  }
}

///|
fn get_str(m : Map[String, Json], k : String) -> String raise @types.MlsError {
  match m.get(k) {
    Some(String(s)) => s
    _ => raise @types.MlsError("missing string field: " + k)
  }
}

///|
fn get_opt_str(
  m : Map[String, Json],
  k : String,
) -> String? raise @types.MlsError {
  match m.get(k) {
    None | Some(Null) => None
    Some(String(s)) => Some(s)
    _ => raise @types.MlsError("expected optional string field: " + k)
  }
}

///|
fn get_hex(m : Map[String, Json], k : String) -> Bytes raise @types.MlsError {
  @codec.hex_decode(get_str(m, k))
}

///|
fn get_uint(m : Map[String, Json], k : String) -> UInt32 raise @types.MlsError {
  match m.get(k) {
    Some(Number(n, ..)) => n.to_int64().to_uint()
    _ => raise @types.MlsError("missing numeric field: " + k)
  }
}

///|
fn get_u64(m : Map[String, Json], k : String) -> UInt64 raise @types.MlsError {
  match m.get(k) {
    Some(Number(n, ..)) => n.to_int64().reinterpret_as_uint64()
    _ => raise @types.MlsError("missing numeric field: " + k)
  }
}

///|
fn get_arr(
  m : Map[String, Json],
  k : String,
) -> Array[Json] raise @types.MlsError {
  match m.get(k) {
    Some(Array(a)) => a
    _ => raise @types.MlsError("missing array field: " + k)
  }
}

///|
fn expect_eq_bytes(
  label : String,
  actual : Bytes,
  expected : Bytes,
) -> Unit raise @types.MlsError {
  if !@crypto.constant_time_eq(actual, expected) {
    raise @types.MlsError(
      "\{label} mismatch: got \{@codec.hex_encode(actual)}, expected \{@codec.hex_encode(expected)}",
    )
  }
}

///|
fn parse_opt_uint(j : Json) -> UInt32? raise @types.MlsError {
  match j {
    Null => None
    Number(n, ..) => Some(n.to_int64().to_uint())
    _ => raise @types.MlsError("expected optional uint")
  }
}

///|
#export_name("verify_tree_math")
pub fn verify_tree_math(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let n_leaves = get_uint(m, "n_leaves")
    let n_nodes = get_uint(m, "n_nodes")
    let expected_root = get_uint(m, "root")
    if @treemath.node_width(n_leaves) != n_nodes {
      raise @types.MlsError("n_nodes mismatch")
    }
    if @treemath.root(n_leaves) != expected_root {
      raise @types.MlsError("root mismatch")
    }
    let left_arr = get_arr(m, "left")
    let right_arr = get_arr(m, "right")
    let parent_arr = get_arr(m, "parent")
    let sibling_arr = get_arr(m, "sibling")
    for i = 0; i < n_nodes.reinterpret_as_int(); i = i + 1 {
      let x = i.reinterpret_as_uint()
      if @treemath.left(x) != parse_opt_uint(left_arr[i]) {
        raise @types.MlsError("left[\{i}] mismatch")
      }
      if @treemath.right(x, n_leaves) != parse_opt_uint(right_arr[i]) {
        raise @types.MlsError("right[\{i}] mismatch")
      }
      if @treemath.parent(x, n_leaves) != parse_opt_uint(parent_arr[i]) {
        raise @types.MlsError("parent[\{i}] mismatch")
      }
      if @treemath.sibling(x, n_leaves) != parse_opt_uint(sibling_arr[i]) {
        raise @types.MlsError("sibling[\{i}] mismatch")
      }
    }
    ok_json("n_leaves=\{n_leaves}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_deserialization")
pub fn verify_deserialization(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let hdr = get_hex(m, "vlbytes_header")
    let expected_len = get_uint(m, "length").reinterpret_as_int()
    let r = @codec.Reader::new(hdr)
    let actual = r.read_vl_len()
    r.ensure_eof()
    if actual != expected_len {
      raise @types.MlsError(
        "vl_len mismatch: got \{actual}, expected \{expected_len}",
      )
    }
    let w = @codec.Writer::new()
    w.write_vl_len(expected_len)
    expect_eq_bytes("vlbytes_header roundtrip", w.to_bytes(), hdr)
    ok_json("length=\{expected_len}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_crypto_basics")
pub fn verify_crypto_basics(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))

    let rh = get_obj(m.get("ref_hash").unwrap())
    expect_eq_bytes(
      "ref_hash",
      @crypto.ref_hash(suite, get_str(rh, "label"), get_hex(rh, "value")),
      get_hex(rh, "out"),
    )

    let ewl = get_obj(m.get("expand_with_label").unwrap())
    expect_eq_bytes(
      "expand_with_label",
      @crypto.expand_with_label(
        suite,
        get_hex(ewl, "secret"),
        get_str(ewl, "label"),
        get_hex(ewl, "context"),
        get_uint(ewl, "length").reinterpret_as_int(),
      ),
      get_hex(ewl, "out"),
    )

    let ds = get_obj(m.get("derive_secret").unwrap())
    expect_eq_bytes(
      "derive_secret",
      @crypto.derive_secret(suite, get_hex(ds, "secret"), get_str(ds, "label")),
      get_hex(ds, "out"),
    )

    let dts = get_obj(m.get("derive_tree_secret").unwrap())
    expect_eq_bytes(
      "derive_tree_secret",
      @crypto.derive_tree_secret(
        suite,
        get_hex(dts, "secret"),
        get_str(dts, "label"),
        get_uint(dts, "generation"),
        get_uint(dts, "length").reinterpret_as_int(),
      ),
      get_hex(dts, "out"),
    )

    let swl = get_obj(m.get("sign_with_label").unwrap())
    let s_priv = get_hex(swl, "priv")
    let s_pub = get_hex(swl, "pub")
    let s_label = get_str(swl, "label")
    let s_content = get_hex(swl, "content")
    let s_sig = get_hex(swl, "signature")
    if !@crypto.verify_with_label(suite, s_pub, s_label, s_content, s_sig) {
      raise @types.MlsError("sign_with_label vector signature verify failed")
    }
    let own_sig = @crypto.sign_with_label(suite, s_priv, s_label, s_content)
    if !@crypto.verify_with_label(suite, s_pub, s_label, s_content, own_sig) {
      raise @types.MlsError("sign_with_label self-signed verify failed")
    }

    let enwl = get_obj(m.get("encrypt_with_label").unwrap())
    let e_priv = get_hex(enwl, "priv")
    let e_pub = get_hex(enwl, "pub")
    let e_label = get_str(enwl, "label")
    let e_ctx = get_hex(enwl, "context")
    let e_pt = get_hex(enwl, "plaintext")
    let dec = @crypto.decrypt_with_label(
      suite,
      e_priv,
      e_label,
      e_ctx,
      get_hex(enwl, "kem_output"),
      get_hex(enwl, "ciphertext"),
    )
    expect_eq_bytes("decrypt_with_label", dec, e_pt)
    let eph = @crypto.deterministic_bytes(
      suite,
      b"tv-eph",
      "e",
      suite.kem_secret_len(),
    )
    let ct = @crypto.encrypt_with_label(suite, e_pub, e_label, e_ctx, e_pt, eph)
    let dec2 = @crypto.decrypt_with_label(
      suite,
      e_priv,
      e_label,
      e_ctx,
      ct.kem_output,
      ct.ciphertext,
    )
    expect_eq_bytes("encrypt_with_label roundtrip", dec2, e_pt)
    ok_json("CS\{suite.to_u16()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_secret_tree")
pub fn verify_secret_tree(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let sd = get_obj(m.get("sender_data").unwrap())
    let (sdk, sdn) = @secret_tree.sender_data_key_nonce(
      suite,
      get_hex(sd, "sender_data_secret"),
      get_hex(sd, "ciphertext"),
    )
    expect_eq_bytes("sender_data_key", sdk, get_hex(sd, "key"))
    expect_eq_bytes("sender_data_nonce", sdn, get_hex(sd, "nonce"))

    let enc_sec = get_hex(m, "encryption_secret")
    let leaves = get_arr(m, "leaves")
    let st = @secret_tree.SecretTree::new(
      suite,
      enc_sec,
      leaves.length().reinterpret_as_uint(),
      max_forward_distance=100000U,
    )
    for li = 0; li < leaves.length(); li = li + 1 {
      let entries = match leaves[li] {
        Array(a) => a
        _ => raise @types.MlsError("expected leaf generation array")
      }
      for entry_j in entries {
        let entry = get_obj(entry_j)
        let gen = get_uint(entry, "generation")
        let hs = st.key_nonce_for_generation(
          li.reinterpret_as_uint(),
          Proposal,
          gen,
        )
        expect_eq_bytes(
          "handshake_key[\{li}][\{gen}]",
          hs.key,
          get_hex(entry, "handshake_key"),
        )
        expect_eq_bytes(
          "handshake_nonce[\{li}][\{gen}]",
          hs.nonce,
          get_hex(entry, "handshake_nonce"),
        )
        let app = st.key_nonce_for_generation(
          li.reinterpret_as_uint(),
          Application,
          gen,
        )
        expect_eq_bytes(
          "application_key[\{li}][\{gen}]",
          app.key,
          get_hex(entry, "application_key"),
        )
        expect_eq_bytes(
          "application_nonce[\{li}][\{gen}]",
          app.nonce,
          get_hex(entry, "application_nonce"),
        )
      }
    }
    ok_json("CS\{suite.to_u16()} leaves=\{leaves.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_key_schedule")
pub fn verify_key_schedule(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let group_id = get_hex(m, "group_id")
    let mut init_sec = get_hex(m, "initial_init_secret")
    let epochs = get_arr(m, "epochs")
    for i = 0; i < epochs.length(); i = i + 1 {
      let ep = get_obj(epochs[i])
      let ctx : @types.GroupContext = {
        version: @types.PROTOCOL_VERSION_MLS10,
        cipher_suite: suite.to_u16(),
        group_id,
        epoch: i.to_uint64(),
        tree_hash: get_hex(ep, "tree_hash"),
        confirmed_transcript_hash: get_hex(ep, "confirmed_transcript_hash"),
        extensions: [],
      }
      let ctx_bytes = @codec.encode_group_context_bytes(ctx)
      expect_eq_bytes("group_context", ctx_bytes, get_hex(ep, "group_context"))
      let secrets = @key_schedule.EpochSecrets::advance(
        suite,
        init_sec,
        get_hex(ep, "commit_secret"),
        get_hex(ep, "psk_secret"),
        ctx_bytes,
      )
      expect_eq_bytes(
        "joiner_secret",
        secrets.joiner_secret,
        get_hex(ep, "joiner_secret"),
      )
      expect_eq_bytes(
        "welcome_secret",
        secrets.welcome_secret,
        get_hex(ep, "welcome_secret"),
      )
      expect_eq_bytes(
        "init_secret",
        secrets.init_secret,
        get_hex(ep, "init_secret"),
      )
      expect_eq_bytes(
        "sender_data_secret",
        secrets.sender_data_secret,
        get_hex(ep, "sender_data_secret"),
      )
      expect_eq_bytes(
        "encryption_secret",
        secrets.encryption_secret,
        get_hex(ep, "encryption_secret"),
      )
      expect_eq_bytes(
        "exporter_secret",
        secrets.exporter_secret,
        get_hex(ep, "exporter_secret"),
      )
      expect_eq_bytes(
        "epoch_authenticator",
        secrets.epoch_authenticator,
        get_hex(ep, "epoch_authenticator"),
      )
      expect_eq_bytes(
        "external_secret",
        secrets.external_secret,
        get_hex(ep, "external_secret"),
      )
      expect_eq_bytes(
        "confirmation_key",
        secrets.confirmation_key,
        get_hex(ep, "confirmation_key"),
      )
      expect_eq_bytes(
        "membership_key",
        secrets.membership_key,
        get_hex(ep, "membership_key"),
      )
      expect_eq_bytes(
        "resumption_psk",
        secrets.resumption_psk,
        get_hex(ep, "resumption_psk"),
      )
      let (_, ext_pub) = secrets.external_key_pair()
      expect_eq_bytes("external_pub", ext_pub, get_hex(ep, "external_pub"))
      let exp = get_obj(ep.get("exporter").unwrap())
      let exported = secrets.export_secret(
        get_str(exp, "label"),
        get_hex(exp, "context"),
        get_uint(exp, "length").reinterpret_as_int(),
      )
      expect_eq_bytes("exporter.secret", exported, get_hex(exp, "secret"))
      init_sec = secrets.init_secret
    }
    ok_json("CS\{suite.to_u16()} epochs=\{epochs.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_psk_secret")
pub fn verify_psk_secret(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let psks_arr = get_arr(m, "psks")
    let pairs : Array[(@types.PreSharedKeyID, Bytes)] = []
    for item in psks_arr {
      let o = get_obj(item)
      let id : @types.PreSharedKeyID = {
        psk: External(get_hex(o, "psk_id")),
        psk_nonce: get_hex(o, "psk_nonce"),
      }
      pairs.push((id, get_hex(o, "psk")))
    }
    let actual = @key_schedule.compute_psk_secret(suite, pairs)
    expect_eq_bytes("psk_secret", actual, get_hex(m, "psk_secret"))
    ok_json("CS\{suite.to_u16()} psks=\{pairs.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_transcript_hashes")
pub fn verify_transcript_hashes(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let conf_key = get_hex(m, "confirmation_key")
    let ac_bytes = get_hex(m, "authenticated_content")
    let r = @codec.Reader::new(ac_bytes)
    let ac = @codec.decode_authenticated_content(r)
    r.ensure_eof()
    let interim_before = get_hex(m, "interim_transcript_hash_before")
    let confirmed_after = @key_schedule.compute_confirmed_transcript_hash(
      suite,
      interim_before,
      ac.wire_format,
      ac.content,
      ac.auth.signature,
    )
    expect_eq_bytes(
      "confirmed_transcript_hash_after",
      confirmed_after,
      get_hex(m, "confirmed_transcript_hash_after"),
    )
    let tag = match ac.auth.confirmation_tag {
      Some(t) => t
      None =>
        raise @types.MlsError("AuthenticatedContent missing confirmation_tag")
    }
    let expected_tag = @key_schedule.compute_confirmation_tag(
      suite, conf_key, confirmed_after,
    )
    expect_eq_bytes("confirmation_tag", expected_tag, tag)
    let interim_after = @key_schedule.compute_interim_transcript_hash(
      suite, confirmed_after, tag,
    )
    expect_eq_bytes(
      "interim_transcript_hash_after",
      interim_after,
      get_hex(m, "interim_transcript_hash_after"),
    )
    ok_json("CS\{suite.to_u16()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_message_protection")
pub fn verify_message_protection(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let ctx : @types.GroupContext = {
      version: @types.PROTOCOL_VERSION_MLS10,
      cipher_suite: suite.to_u16(),
      group_id: get_hex(m, "group_id"),
      epoch: get_u64(m, "epoch"),
      tree_hash: get_hex(m, "tree_hash"),
      confirmed_transcript_hash: get_hex(m, "confirmed_transcript_hash"),
      extensions: [],
    }
    let sig_priv = get_hex(m, "signature_priv")
    let sig_pub = get_hex(m, "signature_pub")
    let enc_sec = get_hex(m, "encryption_secret")
    let sd_sec = get_hex(m, "sender_data_secret")
    let mk = get_hex(m, "membership_key")

    // 1. Proposal
    let prop_bytes = get_hex(m, "proposal")
    let rp = @codec.Reader::new(prop_bytes)
    let prop = @codec.decode_proposal(rp)
    rp.ensure_eof()
    match @codec.decode_mls_message(get_hex(m, "proposal_pub")) {
      PublicMessage(pm) => {
        let ac = @framing.unprotect_public_message(
          suite,
          pm,
          Some(ctx),
          sig_pub,
          Some(mk),
        )
        if ac.content.body != Proposal(prop) {
          raise @types.MlsError("proposal_pub body mismatch")
        }
      }
      _ => raise @types.MlsError("expected PublicMessage for proposal_pub")
    }
    let st_prop = @secret_tree.SecretTree::new(suite, enc_sec, 2U)
    match @codec.decode_mls_message(get_hex(m, "proposal_priv")) {
      PrivateMessage(pm) => {
        let (ac, _) = @framing.unprotect_private_message(
          suite,
          pm,
          ctx,
          st_prop,
          sd_sec,
          _li => sig_pub,
        )
        if ac.content.body != Proposal(prop) {
          raise @types.MlsError("proposal_priv body mismatch")
        }
      }
      _ => raise @types.MlsError("expected PrivateMessage for proposal_priv")
    }

    // 2. Commit
    let commit_bytes = get_hex(m, "commit")
    let rc = @codec.Reader::new(commit_bytes)
    let commit = @codec.decode_commit(rc)
    rc.ensure_eof()
    match @codec.decode_mls_message(get_hex(m, "commit_pub")) {
      PublicMessage(pm) => {
        let ac = @framing.unprotect_public_message(
          suite,
          pm,
          Some(ctx),
          sig_pub,
          Some(mk),
        )
        if ac.content.body != Commit(commit) {
          raise @types.MlsError("commit_pub body mismatch")
        }
      }
      _ => raise @types.MlsError("expected PublicMessage for commit_pub")
    }
    let st_commit = @secret_tree.SecretTree::new(suite, enc_sec, 2U)
    match @codec.decode_mls_message(get_hex(m, "commit_priv")) {
      PrivateMessage(pm) => {
        let (ac, _) = @framing.unprotect_private_message(
          suite,
          pm,
          ctx,
          st_commit,
          sd_sec,
          _li => sig_pub,
        )
        if ac.content.body != Commit(commit) {
          raise @types.MlsError("commit_priv body mismatch")
        }
      }
      _ => raise @types.MlsError("expected PrivateMessage for commit_priv")
    }

    // 3. Application (PrivateMessage OK, PublicMessage MUST fail)
    let app_bytes = get_hex(m, "application")
    let st_app = @secret_tree.SecretTree::new(suite, enc_sec, 2U)
    match @codec.decode_mls_message(get_hex(m, "application_priv")) {
      PrivateMessage(pm) => {
        let (ac, _) = @framing.unprotect_private_message(
          suite,
          pm,
          ctx,
          st_app,
          sd_sec,
          _li => sig_pub,
        )
        if ac.content.body != Application(app_bytes) {
          raise @types.MlsError("application_priv body mismatch")
        }
      }
      _ => raise @types.MlsError("expected PrivateMessage for application_priv")
    }
    let app_fc : @types.FramedContent = {
      group_id: ctx.group_id,
      epoch: ctx.epoch,
      sender: Member(1U),
      authenticated_data: b"",
      body: Application(app_bytes),
    }
    let rejected = try {
      ignore(
        @framing.protect_public_message(
          suite,
          app_fc,
          Some(ctx),
          sig_priv,
          Some(mk),
          None,
        ),
      )
      false
    } catch {
      _ => true
    }
    if !rejected {
      raise @types.MlsError("PublicMessage application must be rejected")
    }
    ok_json("CS\{suite.to_u16()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_welcome")
pub fn verify_welcome(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let init_priv = get_hex(m, "init_priv")
    let signer_pub = get_hex(m, "signer_pub")
    let kp = match @codec.decode_mls_message(get_hex(m, "key_package")) {
      KeyPackage(k) => k
      _ => raise @types.MlsError("expected KeyPackage MLSMessage")
    }
    let welcome = match @codec.decode_mls_message(get_hex(m, "welcome")) {
      Welcome(w) => w
      _ => raise @types.MlsError("expected Welcome MLSMessage")
    }
    let dec = @moonmls.decrypt_welcome(suite, welcome, kp, init_priv, _id => {
      raise @types.MlsError("unexpected PSK in welcome.json")
    })
    ignore(
      @moonmls.verify_group_info(
        suite,
        dec.group_info,
        signer_pub,
        dec.group_secrets.joiner_secret,
        dec.psk_secret,
      ),
    )
    ok_json("CS\{suite.to_u16()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_tree_operations")
pub fn verify_tree_operations(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let tree_before = @tree.RatchetTree::decode(get_hex(m, "tree_before"))
    expect_eq_bytes(
      "tree_hash_before",
      tree_before.tree_hash(suite),
      get_hex(m, "tree_hash_before"),
    )
    let pr = @codec.Reader::new(get_hex(m, "proposal"))
    let prop = @codec.decode_proposal(pr)
    pr.ensure_eof()
    let sender = get_uint(m, "proposal_sender")
    match prop {
      Add(kp) => ignore(tree_before.add_leaf(kp.leaf_node))
      Update(leaf) => tree_before.update_leaf(sender, leaf)
      Remove(removed) => tree_before.remove_leaf(removed)
      _ => raise @types.MlsError("unexpected proposal type in tree-operations")
    }
    expect_eq_bytes(
      "tree_after",
      tree_before.encode(),
      get_hex(m, "tree_after"),
    )
    expect_eq_bytes(
      "tree_hash_after",
      tree_before.tree_hash(suite),
      get_hex(m, "tree_hash_after"),
    )
    ok_json("CS\{suite.to_u16()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_tree_validation")
pub fn verify_tree_validation(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let rt = @tree.RatchetTree::decode(get_hex(m, "tree"))
    let gid = get_hex(m, "group_id")
    let res_arr = get_arr(m, "resolutions")
    let hash_arr = get_arr(m, "tree_hashes")
    for i = 0; i < res_arr.length(); i = i + 1 {
      let node = i.reinterpret_as_uint()
      let expected_res : Array[UInt32] = match res_arr[i] {
        Array(items) => {
          let a : Array[UInt32] = []
          for it in items {
            match it {
              Number(n, ..) => a.push(n.to_int64().to_uint())
              _ => raise @types.MlsError("expected uint in resolutions")
            }
          }
          a
        }
        _ => raise @types.MlsError("expected array in resolutions")
      }
      let actual_res = rt.resolution(node)
      if actual_res != expected_res {
        raise @types.MlsError("resolution[\{i}] mismatch")
      }
      let expected_h = match hash_arr[i] {
        String(s) => @codec.hex_decode(s)
        _ => raise @types.MlsError("expected hex string in tree_hashes")
      }
      expect_eq_bytes(
        "tree_hash[\{i}]",
        rt.node_tree_hash(suite, node),
        expected_h,
      )
    }
    rt.verify_parent_hashes(suite)
    rt.verify_all_leaf_signatures(suite, gid)
    ok_json("CS\{suite.to_u16()} nodes=\{res_arr.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_treekem")
pub fn verify_treekem(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let gid = get_hex(m, "group_id")
    let epoch = get_u64(m, "epoch")
    let cth = get_hex(m, "confirmed_transcript_hash")
    let rt = @tree.RatchetTree::decode(get_hex(m, "ratchet_tree"))

    let priv_map : Map[UInt32, @tree.PrivateTreeState] = Map([])
    for item in get_arr(m, "leaves_private") {
      let lp = get_obj(item)
      let li = get_uint(lp, "index")
      let ps = @tree.PrivateTreeState::new(
        li,
        get_hex(lp, "encryption_priv"),
        get_hex(lp, "signature_priv"),
      )
      for psec_j in get_arr(lp, "path_secrets") {
        let psec = get_obj(psec_j)
        ps.set_path_secret(
          suite,
          get_uint(psec, "node"),
          get_hex(psec, "path_secret"),
        )
      }
      priv_map[li] = ps
    }

    let build_ctx = fn(th : Bytes) -> Bytes raise @types.MlsError {
      @codec.encode_group_context_bytes({
        version: @types.PROTOCOL_VERSION_MLS10,
        cipher_suite: suite.to_u16(),
        group_id: gid,
        epoch,
        tree_hash: th,
        confirmed_transcript_hash: cth,
        extensions: [],
      })
    }

    let ups = get_arr(m, "update_paths")
    for up_j in ups {
      let up_o = get_obj(up_j)
      let sender = get_uint(up_o, "sender")
      let ur = @codec.Reader::new(get_hex(up_o, "update_path"))
      let up = @codec.decode_update_path(ur)
      ur.ensure_eof()
      let expected_cs = get_hex(up_o, "commit_secret")
      let expected_th = get_hex(up_o, "tree_hash_after")
      let expected_psecs = get_arr(up_o, "path_secrets")

      let merged = rt.merge_update_path(suite, gid, sender, up)
      expect_eq_bytes("tree_hash_after", merged.tree_hash(suite), expected_th)

      for j = 0; j < expected_psecs.length(); j = j + 1 {
        let j_leaf = j.reinterpret_as_uint()
        if j_leaf != sender {
          match expected_psecs[j] {
            Null => ()
            String(hex_ps) =>
              match priv_map.get(j_leaf) {
                Some(j_priv) => {
                  let proc = rt.process_update_path(
                    suite,
                    gid,
                    sender,
                    up,
                    [],
                    j_priv,
                    build_ctx,
                  )
                  expect_eq_bytes(
                    "path_secret[\{j}]",
                    proc.decrypted_path_secret,
                    @codec.hex_decode(hex_ps),
                  )
                  expect_eq_bytes(
                    "commit_secret[\{j}]",
                    proc.commit_secret,
                    expected_cs,
                  )
                }
                None => ()
              }
            _ => ()
          }
        }
      }
    }
    ok_json("CS\{suite.to_u16()} update_paths=\{ups.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
#export_name("verify_passive_client")
pub fn verify_passive_client(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    let suite = @types.CipherSuite::from_u16(get_uint(m, "cipher_suite"))
    let ext_psks : Map[Bytes, Bytes] = Map([])
    for item in get_arr(m, "external_psks") {
      let o = get_obj(item)
      ext_psks[get_hex(o, "psk_id")] = get_hex(o, "psk")
    }
    let kp = match @codec.decode_mls_message(get_hex(m, "key_package")) {
      KeyPackage(k) => k
      _ => raise @types.MlsError("expected KeyPackage MLSMessage")
    }
    let bundle : @moonmls.KeyPackageBundle = {
      key_package: kp,
      init_priv: get_hex(m, "init_priv"),
      encryption_priv: get_hex(m, "encryption_priv"),
      signature_priv: get_hex(m, "signature_priv"),
    }
    let welcome_msg = @codec.decode_mls_message(get_hex(m, "welcome"))
    let ext_tree : Bytes? = match get_opt_str(m, "ratchet_tree") {
      Some(h) => Some(@codec.hex_decode(h))
      None => None
    }
    let group = @moonmls.Group::join_from_welcome(
      welcome_msg,
      bundle,
      external_tree=ext_tree,
      external_psks=ext_psks,
    )
    expect_eq_bytes(
      "initial_epoch_authenticator",
      group.epoch_authenticator(),
      get_hex(m, "initial_epoch_authenticator"),
    )
    let epochs = get_arr(m, "epochs")
    for i = 0; i < epochs.length(); i = i + 1 {
      let ep = get_obj(epochs[i])
      for prop_j in get_arr(ep, "proposals") {
        let p_hex = match prop_j {
          String(s) => s
          _ => raise @types.MlsError("expected hex proposal string")
        }
        ignore(
          group.stage_proposal(
            @codec.decode_mls_message(@codec.hex_decode(p_hex)),
          ),
        )
      }
      let commit_msg = @codec.decode_mls_message(get_hex(ep, "commit"))
      group.process_commit(commit_msg)
      expect_eq_bytes(
        "epoch[\{i}].epoch_authenticator",
        group.epoch_authenticator(),
        get_hex(ep, "epoch_authenticator"),
      )
    }
    ok_json("CS\{suite.to_u16()} epochs=\{epochs.length()}")
  } catch {
    e => err_json(explain(e))
  }
}

///|
/// Verify RFC 9420 `messages.json`: decode and canonically re-encode all 17 wire structs.
#export_name("verify_messages")
pub fn verify_messages(input : String) -> String {
  try {
    let m = get_obj(@json.parse(input))
    for
      k in [
        "mls_welcome", "mls_group_info", "mls_key_package", "public_message_application",
        "public_message_proposal", "public_message_commit", "private_message",
      ] {
      let raw = get_hex(m, k)
      let dec = @codec.decode_mls_message(raw)
      expect_eq_bytes(k, @codec.encode_mls_message(dec), raw)
    }
    let rt_raw = get_hex(m, "ratchet_tree")
    let rt_nodes = @codec.decode_ratchet_tree(rt_raw)
    expect_eq_bytes(
      "ratchet_tree",
      @codec.encode_ratchet_tree(rt_nodes),
      rt_raw,
    )

    let gs_raw = get_hex(m, "group_secrets")
    let gs = @codec.decode_group_secrets(gs_raw)
    expect_eq_bytes("group_secrets", @codec.encode_group_secrets(gs), gs_raw)

    let commit_raw = get_hex(m, "commit")
    let cr = @codec.Reader::new(commit_raw)
    let commit = @codec.decode_commit(cr)
    cr.ensure_eof()
    let cw = @codec.Writer::new()
    @codec.encode_commit(cw, commit)
    expect_eq_bytes("commit", cw.to_bytes(), commit_raw)

    // Bare proposal bodies: prepend uint16 proposal_type (1..7) and roundtrip via Proposal codec.
    let prop_fields : Array[(String, UInt32)] = [
      ("add_proposal", 1U),
      ("update_proposal", 2U),
      ("remove_proposal", 3U),
      ("pre_shared_key_proposal", 4U),
      ("re_init_proposal", 5U),
      ("external_init_proposal", 6U),
      ("group_context_extensions_proposal", 7U),
    ]
    for item in prop_fields {
      let (field, ptype) = item
      let body = get_hex(m, field)
      let pw = @codec.Writer::new()
      pw.write_u16(ptype)
      pw.write_raw(body)
      let full = pw.to_bytes()
      let pr = @codec.Reader::new(full)
      let dec = @codec.decode_proposal(pr)
      pr.ensure_eof()
      let rw = @codec.Writer::new()
      @codec.encode_proposal(rw, dec)
      expect_eq_bytes(field, rw.to_bytes(), full)
    }
    ok_json("17 wire structs roundtripped")
  } catch {
    e => err_json(explain(e))
  }
}
