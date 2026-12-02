///|
fn make_test_leaf(
  suite : @types.CipherSuite,
  name : String,
) -> (@types.LeafNode, Bytes, Bytes) raise @types.MlsError {
  let sig_priv = @crypto.deterministic_bytes(
    suite,
    @codec.ascii_bytes("sig-" + name),
    "sig",
    32,
  )
  let sig_pub = @crypto.signature_public_key(suite, sig_priv)
  let enc_ikm = @crypto.deterministic_bytes(
    suite,
    @codec.ascii_bytes("enc-" + name),
    "enc",
    suite.kem_secret_len(),
  )
  let (enc_priv, enc_pub) = @crypto.kem_derive_key_pair(suite, enc_ikm)
  let unsigned : @types.LeafNode = {
    encryption_key: enc_pub,
    signature_key: sig_pub,
    credential: Basic(@codec.ascii_bytes(name)),
    capabilities: @types.Capabilities::default_for(suite),
    leaf_node_source: KeyPackage({ not_before: 0UL, not_after: 9999999999UL, }),
    extensions: [],
    signature: b"",
  }
  let tbs = @codec.encode_leaf_node_tbs(unsigned, None, None)
  let sig = @crypto.sign_with_label(suite, sig_priv, "LeafNodeTBS", tbs)
  ({ ..unsigned, signature: sig, }, enc_priv, sig_priv)
}

///|
test "TreeKEM UpdatePath creation, decryption, parent hash verification, and commit secret agreement" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let gid = b"team-mls"
  let (alice_leaf, alice_enc, alice_sig) = make_test_leaf(suite, "alice")
  let (bob_leaf, bob_enc, bob_sig) = make_test_leaf(suite, "bob")
  let (carol_leaf, carol_enc, carol_sig) = make_test_leaf(suite, "carol")

  let t = @tree.RatchetTree::new_single(alice_leaf)
  assert_eq(t.add_leaf(bob_leaf), 1U)
  assert_eq(t.add_leaf(carol_leaf), 2U)
  assert_eq(t.n_leaves(), 4U)

  let alice_priv = @tree.PrivateTreeState::new(0U, alice_enc, alice_sig)
  let bob_priv = @tree.PrivateTreeState::new(1U, bob_enc, bob_sig)
  let carol_priv = @tree.PrivateTreeState::new(2U, carol_enc, carol_sig)

  let build_ctx = fn(th : Bytes) -> Bytes raise @types.MlsError {
    @codec.encode_group_context_bytes({
      version: @types.PROTOCOL_VERSION_MLS10,
      cipher_suite: suite.to_u16(),
      group_id: gid,
      epoch: 1UL,
      tree_hash: th,
      confirmed_transcript_hash: @crypto.zeros(32),
      extensions: [],
    })
  }

  let leaf_secret = @crypto.deterministic_bytes(suite, b"commit-1", "ls", 32)
  let created = t.create_update_path(
    suite,
    gid,
    alice_priv,
    leaf_secret,
    b"hpke-1",
    [],
    build_ctx,
  )
  created.new_tree.verify_parent_hashes(suite)
  created.new_tree.verify_all_leaf_signatures(suite, gid)

  let bob_res = t.process_update_path(
    suite,
    gid,
    0U,
    created.update_path,
    [],
    bob_priv,
    build_ctx,
  )
  let carol_res = t.process_update_path(
    suite,
    gid,
    0U,
    created.update_path,
    [],
    carol_priv,
    build_ctx,
  )
  assert_eq(bob_res.commit_secret, created.commit_secret)
  assert_eq(carol_res.commit_secret, created.commit_secret)
  assert_eq(
    bob_res.new_tree.tree_hash(suite),
    created.new_tree.tree_hash(suite),
  )
  assert_eq(
    carol_res.new_tree.tree_hash(suite),
    created.new_tree.tree_hash(suite),
  )

  // Now Carol commits in epoch 2 using her updated tree & private state!
  let carol_secret = @crypto.deterministic_bytes(suite, b"commit-2", "ls", 32)
  let created2 = carol_res.new_tree.create_update_path(
    suite,
    gid,
    carol_res.new_private_state,
    carol_secret,
    b"hpke-2",
    [],
    build_ctx,
  )
  created2.new_tree.verify_parent_hashes(suite)
  let alice_res2 = created.new_tree.process_update_path(
    suite,
    gid,
    2U,
    created2.update_path,
    [],
    created.new_private_state,
    build_ctx,
  )
  let bob_res2 = bob_res.new_tree.process_update_path(
    suite,
    gid,
    2U,
    created2.update_path,
    [],
    bob_res.new_private_state,
    build_ctx,
  )
  assert_eq(alice_res2.commit_secret, created2.commit_secret)
  assert_eq(bob_res2.commit_secret, created2.commit_secret)
}
