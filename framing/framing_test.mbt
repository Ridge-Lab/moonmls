///|
test "framing protects/unprotects PrivateMessage & PublicMessage and rejects forbidden/tampered frames" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let sig_priv = @crypto.deterministic_bytes(suite, b"alice-sig", "sig", 32)
  let sig_pub = @crypto.signature_public_key(suite, sig_priv)
  let enc_sec = @crypto.deterministic_bytes(suite, b"epoch-enc", "enc", 32)
  let sd_sec = @crypto.deterministic_bytes(suite, b"epoch-sd", "sd", 32)
  let mk = @crypto.deterministic_bytes(suite, b"epoch-mk", "mk", 32)
  let ctx : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: suite.to_u16(),
    group_id: b"grp-1",
    epoch: 3UL,
    tree_hash: @crypto.zeros(32),
    confirmed_transcript_hash: @crypto.zeros(32),
    extensions: [],
  }
  let app_content : @types.FramedContent = {
    group_id: b"grp-1",
    epoch: 3UL,
    sender: Member(1U),
    authenticated_data: b"aad-header",
    body: Application(b"secret message"),
  }
  // Application MUST NOT be sent as PublicMessage (RFC 9420 §6.2).
  let pub_app_rejected = try {
    ignore(
      @framing.protect_public_message(
        suite,
        app_content,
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
  assert_true(pub_app_rejected)

  // PrivateMessage roundtrip with padding.
  let tx_tree = @secret_tree.SecretTree::new(suite, enc_sec, 2U)
  let rx_tree = @secret_tree.SecretTree::new(suite, enc_sec, 2U)
  let pm = @framing.protect_private_message(
    suite,
    app_content,
    ctx,
    sig_priv,
    tx_tree,
    sd_sec,
    b"\x11\x22\x33\x44",
    None,
    padding_len=8,
  )
  let (ac, sd) = @framing.unprotect_private_message(
    suite,
    pm,
    ctx,
    rx_tree,
    sd_sec,
    fn(_leaf) { sig_pub },
  )
  assert_eq(sd.leaf_index, 1U)
  assert_eq(sd.generation, 0U)
  assert_eq(ac.content, app_content)

  // PublicMessage proposal roundtrip + tampered membership_tag rejection.
  let prop_content : @types.FramedContent = {
    group_id: b"grp-1",
    epoch: 3UL,
    sender: Member(1U),
    authenticated_data: b"",
    body: Proposal(Remove(0U)),
  }
  let pub_msg = @framing.protect_public_message(
    suite,
    prop_content,
    Some(ctx),
    sig_priv,
    Some(mk),
    None,
  )
  let verified = @framing.unprotect_public_message(
    suite,
    pub_msg,
    Some(ctx),
    sig_pub,
    Some(mk),
  )
  assert_eq(verified.content, prop_content)

  let bad_tag_rejected = try {
    ignore(
      @framing.unprotect_public_message(
        suite,
        { ..pub_msg, membership_tag: Some(@crypto.zeros(32)), },
        Some(ctx),
        sig_pub,
        Some(mk),
      ),
    )
    false
  } catch {
    _ => true
  }
  assert_true(bad_tag_rejected)
}
