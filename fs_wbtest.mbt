///|
/// White-box Forward Secrecy verification tests for `Ridge-Lab/moonmls` (RFC 9420 §9.2, §16.4).
/// Directly inspects private `Group` fields (`secrets`, `secret_tree`, `priv_state`)
/// to prove that NO epoch root secret (`encryption_secret`, `epoch_secret`, `joiner_secret`,
/// `welcome_secret`, `confirmation_key`) or consumed ancestor/leaf secret survives message consumption.

///|
test "whitebox FS: Group retains ActiveEpochSecrets only and erases all consumed SecretTree path secrets" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = Group::create(suite, b"wb-fs-room", b"alice", b"wb-fs-alice-0001")
  let bob_kp = generate_key_package(suite, b"bob", b"wb-fs-bob-000002")
  let carol_kp = generate_key_package(suite, b"carol", b"wb-fs-carol-0003")
  let dave_kp = generate_key_package(suite, b"dave", b"wb-fs-dave-00004")

  // Capture a copy of Bob's KeyPackage before join ONLY so this white-box test can independently
  // compute the ground-truth transient `EpochSecrets` (encryption_secret, epoch_secret, joiner_secret,
  // welcome_secret, confirmation_key) and prove NONE of them survive inside Bob's live `Group` state!
  let bob_kp_for_oracle = bob_kp.copy()

  let c1 = alice.commit(
    inline_proposals=[
      Add(bob_kp.key_package),
      Add(carol_kp.key_package),
      Add(dave_kp.key_package),
    ],
    b"wb-fs-commit-001",
    b"wb-fs-hpke-00001",
  )
  let welcome = c1.welcome.unwrap()
  let welcome_raw = match welcome {
    Welcome(w) => w
    _ => fail("expected Welcome")
  }
  let oracle_dec = decrypt_welcome(
    suite,
    welcome_raw,
    bob_kp_for_oracle.key_package,
    bob_kp_for_oracle.init_priv,
    _ => raise @types.MlsError("no psk expected"),
  )
  let oracle_ctx = @codec.encode_group_context_bytes(
    oracle_dec.group_info.group_context,
  )
  let oracle_epoch_secrets = @key_schedule.EpochSecrets::from_joiner_secret(
    suite,
    oracle_dec.group_secrets.joiner_secret,
    oracle_dec.psk_secret,
    oracle_ctx,
  )

  let bob = Group::join_from_welcome(welcome, bob_kp)
  assert_true(bob_kp.is_init_priv_erased())

  // 1. Structural & value-level proof: Group.secrets is `ActiveEpochSecrets` and NONE of its
  // retained fields equal any of the 5 forbidden ephemeral/root secrets!
  let retained_fields : Array[Bytes] = [
    bob.secrets.sender_data_secret,
    bob.secrets.exporter_secret,
    bob.secrets.epoch_authenticator,
    bob.secrets.external_secret,
    bob.secrets.membership_key,
    bob.secrets.init_secret,
  ]
  let forbidden_ephemeral_secrets : Array[Bytes] = [
    oracle_epoch_secrets.joiner_secret,
    oracle_epoch_secrets.welcome_secret,
    oracle_epoch_secrets.epoch_secret,
    oracle_epoch_secrets.encryption_secret,
    oracle_epoch_secrets.confirmation_key,
  ]
  for kept in retained_fields {
    for forbidden in forbidden_ephemeral_secrets {
      assert_false(@crypto.constant_time_eq(kept, forbidden))
    }
  }

  // 2. Consume message gen 0 from Alice (leaf 0) on both Alice and Bob.
  // In a 4-leaf tree (nodes 0..6): root = 3, parent(leaf 0) = 1, leaf 0 = node 0.
  let m0 = alice.encrypt_application(
    b"highly sensitive message 0",
    reuse_guard=b"\xaa\xbb\xcc\xdd",
  )
  let dec0 = bob.decrypt_application(m0)
  assert_eq(dec0.plaintext, b"highly sensitive message 0")
  assert_eq(dec0.generation, 0U)

  // Every node along leaf 0's path (root 3, parent 1, leaf 0) MUST now be erased on BOTH sender & receiver!
  for g in [alice, bob] {
    assert_false(g.secret_tree.has_root_secret())
    assert_false(g.secret_tree.has_node_secret(3U))
    assert_false(g.secret_tree.has_node_secret(1U))
    assert_false(g.secret_tree.has_node_secret(0U))
    assert_eq(g.secret_tree.next_generation(0U, Application), Some(1U))
    assert_eq(g.secret_tree.out_of_order_count(), 0)
    // Direct attempt to re-derive gen 0 from live SecretTree MUST fail.
    assert_true(
      try {
        ignore(g.secret_tree.key_nonce_for_generation(0U, Application, 0U))
        false
      } catch {
        _ => true
      },
    )
  }

  // 3. Inter-epoch FS: advancing to Epoch 2 replaces `init_secret` and the entire `secret_tree`.
  let ep1_init_secret = bob.secrets.init_secret
  let c2 = alice.commit(b"wb-fs-commit-002", b"wb-fs-hpke-00002")
  bob.process_commit(c2.commit_message)
  assert_eq(bob.epoch(), 2UL)
  assert_false(
    @crypto.constant_time_eq(bob.secrets.init_secret, ep1_init_secret),
  )
  assert_true(
    try {
      ignore(bob.decrypt_application(m0))
      false
    } catch {
      _ => true
    },
  )
}
