///|
/// Security invariants, negative/adversarial tests, and state atomicity regressions
/// for RFC 9420 MLS (Forward Secrecy, Post-Compromise Security, tamper rejection).

///|
fn flip_byte(data : Bytes, index : Int32) -> Bytes {
  Bytes::from_array(
    Array::makei(data.length(), i => {
      if i == index {
        (data[i].to_int() ^ 0xFF).to_byte()
      } else {
        data[i]
      }
    })[:],
  )
}

///|
test "tampered ciphertext, AAD, sender_data, and non-zero padding are rejected" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"sec-room", b"alice", b"sec-seed-alice01",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"sec-seed-bob-002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"sec-commit-00001",
    b"sec-hpke-0000001",
  )
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  let msg = alice.encrypt_application(
    b"confidential payload",
    authenticated_data=b"meta-1",
    reuse_guard=b"\x12\x34\x56\x78",
    padding_len=8,
  )
  let pm = match msg {
    PrivateMessage(p) => p
    _ => fail("expected PrivateMessage")
  }

  // 1. Tampered ciphertext bit MUST fail AEAD auth.
  let bad_ct = @types.MLSMessage::PrivateMessage({
    ..pm,
    ciphertext: flip_byte(pm.ciphertext, pm.ciphertext.length() - 1),
  })
  assert_true(
    try {
      ignore(bob.decrypt_application(bad_ct))
      false
    } catch {
      _ => true
    },
  )

  // 2. Tampered authenticated_data MUST fail AEAD auth.
  let bad_aad = @types.MLSMessage::PrivateMessage({
    ..pm,
    authenticated_data: b"meta-2",
  })
  assert_true(
    try {
      ignore(bob.decrypt_application(bad_aad))
      false
    } catch {
      _ => true
    },
  )

  // 3. Tampered encrypted_sender_data MUST fail sender_data AEAD.
  let bad_sd = @types.MLSMessage::PrivateMessage({
    ..pm,
    encrypted_sender_data: flip_byte(pm.encrypted_sender_data, 0),
  })
  assert_true(
    try {
      ignore(bob.decrypt_application(bad_sd))
      false
    } catch {
      _ => true
    },
  )

  // 4. Original valid gen-0 message STILL decrypts cleanly (tampered packets did NOT burn gen 0!),
  //    and immediately afterwards gen 0 is erased so replaying it fails!
  assert_eq(bob.decrypt_application(msg).plaintext, b"confidential payload")
  assert_false(bob.forward_secrecy_audit().secret_tree_root_present)
  assert_true(
    try {
      ignore(bob.decrypt_application(msg))
      false
    } catch {
      _ => true
    },
  )
  let msg2 = alice.encrypt_application(
    b"second valid payload",
    authenticated_data=b"meta-ok",
    reuse_guard=b"\x99\x88\x77\x66",
  )
  assert_eq(bob.decrypt_application(msg2).plaintext, b"second valid payload")
}

///|
test "tampered commit leaves group state atomic and unchanged" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"atom-room", b"alice", b"atom-seed-alice1",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"atom-seed-bob002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"atom-commit-0001",
    b"atom-hpke-000001",
  )
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  let auth_before = bob.epoch_authenticator()
  let epoch_before = bob.epoch()

  let c2 = alice.commit(b"atom-commit-0002", b"atom-hpke-000002")
  let pub_commit = match c2.commit_message {
    PublicMessage(p) => p
    _ => fail("expected PublicMessage")
  }
  // Tamper confirmation_tag -> MUST reject and keep Bob at epoch 1.
  let bad_tag = @types.MLSMessage::PublicMessage({
    ..pub_commit,
    auth: {
      ..pub_commit.auth,
      confirmation_tag: Some(
        flip_byte(pub_commit.auth.confirmation_tag.unwrap(), 0),
      ),
    },
  })
  assert_true(
    try {
      bob.process_commit(bad_tag)
      false
    } catch {
      _ => true
    },
  )
  assert_eq(bob.epoch(), epoch_before)
  assert_eq(bob.epoch_authenticator(), auth_before)

  // Real untampered commit still applies cleanly afterwards!
  bob.process_commit(c2.commit_message)
  assert_eq(bob.epoch(), 2UL)
  assert_eq(bob.epoch_authenticator(), alice.epoch_authenticator())
}

///|
test "encrypted Commit atomicity: missing referenced Proposal does not burn ratchet and succeeds on retry" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"retry-room", b"alice", b"retry-seed-alice",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"retry-seed-bob02")
  let carol_kp = @moonmls.generate_key_package(
    suite, b"carol", b"retry-seed-car03",
  )
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package), Add(carol_kp.key_package)],
    b"retry-c1-0000001",
    b"retry-h1-0000001",
  )
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  let carol = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), carol_kp)
  let bob_auth_before = bob.epoch_authenticator()

  // Scenario A: Same sender (Alice) creates encrypted Proposal (gen 0) and encrypted Commit (gen 1)
  // referencing it. Bob receives the encrypted Commit BEFORE the Proposal!
  let dave_kp = @moonmls.generate_key_package(
    suite, b"dave", b"retry-seed-dav04",
  )
  let (enc_add_prop, _) = alice.propose(
    Add(dave_kp.key_package),
    reuse_guard=b"\x01\x02\x03\x04",
    encrypted=true,
  )
  let c2 = alice.commit(
    include_staged=true,
    b"retry-c2-0000001",
    b"retry-h2-0000001",
    reuse_guard=b"\x05\x06\x07\x08",
    encrypted=true,
  )

  // 1. Bob tries process_commit BEFORE receiving the referenced Proposal -> MUST fail atomically!
  assert_true(
    try {
      bob.process_commit(c2.commit_message)
      false
    } catch {
      _ => true
    },
  )
  assert_eq(bob.epoch(), 1UL)
  assert_eq(bob.epoch_authenticator(), bob_auth_before)
  // SecretTree root secret was NOT mutated by the rejected Commit!
  assert_true(bob.forward_secrecy_audit().secret_tree_root_present)

  // 2. Misrouting the encrypted Commit into stage_proposal or decrypt_application MUST ALSO NOT burn keys!
  assert_true(
    try {
      ignore(bob.stage_proposal(c2.commit_message))
      false
    } catch {
      _ => true
    },
  )
  assert_true(
    try {
      ignore(bob.decrypt_application(c2.commit_message))
      false
    } catch {
      _ => true
    },
  )
  assert_true(bob.forward_secrecy_audit().secret_tree_root_present)

  // 3. Now Bob receives and stages the missing encrypted Proposal (gen 0), then retries the SAME encrypted Commit (gen 1)!
  ignore(bob.stage_proposal(enc_add_prop))
  bob.process_commit(c2.commit_message)
  assert_eq(bob.epoch(), 2UL)
  assert_eq(bob.member_count(), 4)
  assert_eq(bob.epoch_authenticator(), alice.epoch_authenticator())

  // Scenario B: Cross-sender encrypted Update proposal (Carol gen 0) + encrypted Commit (Alice gen 0).
  // Carol receives encrypted Commit before Bob's encrypted Update proposal, stages it later, and retries!
  ignore(carol.stage_proposal(enc_add_prop))
  carol.process_commit(c2.commit_message)
  let (bob_upd, _) = bob.propose_update(
    b"retry-bob-upd-03",
    reuse_guard=b"\x11\x12\x13\x14",
    encrypted=true,
  )
  ignore(alice.stage_proposal(bob_upd))
  let c3 = alice.commit(
    include_staged=true,
    b"retry-c3-0000001",
    b"retry-h3-0000001",
    reuse_guard=b"\x15\x16\x17\x18",
    encrypted=true,
  )
  // Carol fails first due to missing Bob Update proposal, then stages it and retries cleanly.
  assert_true(
    try {
      carol.process_commit(c3.commit_message)
      false
    } catch {
      _ => true
    },
  )
  assert_eq(carol.epoch(), 2UL)
  ignore(carol.stage_proposal(bob_upd))
  carol.process_commit(c3.commit_message)
  bob.process_commit(c3.commit_message)
  assert_eq(carol.epoch(), 3UL)
  assert_eq(carol.epoch_authenticator(), alice.epoch_authenticator())
  assert_eq(bob.epoch_authenticator(), alice.epoch_authenticator())
}

///|
test "Post-Compromise Security: compromised epoch-1 state cannot read epoch-2 after Update" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"pcs-room", b"alice", b"pcs-seed-alice01",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"pcs-seed-bob-002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"pcs-commit-00001",
    b"pcs-hpke-0000001",
  )
  // Attacker steals Bob's KeyPackage bundle BEFORE Bob joins (simulating epoch-1 key compromise).
  let stolen_bob_kp = bob_kp.copy()
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  // Bob's original KeyPackage init_priv is immediately erased after Welcome join (RFC 9420 §16.4).
  assert_true(bob_kp.is_init_priv_erased())
  let attacker_clone = @moonmls.Group::join_from_welcome(
    c1.welcome.unwrap(),
    stolen_bob_kp,
  )
  // Bob rotates keys via UpdatePath commit (Epoch 2 -> PCS healing!).
  let c2 = bob.commit(b"pcs-heal-leaf-02", b"pcs-heal-hpke-02")
  alice.process_commit(c2.commit_message)
  assert_eq(alice.epoch_authenticator(), bob.epoch_authenticator())
  assert_true(
    !@crypto.constant_time_eq(
      alice.epoch_authenticator(),
      attacker_clone.epoch_authenticator(),
    ),
  )

  // Alice sends epoch-2 message; Bob reads it, compromised epoch-1 attacker CANNOT!
  let m2 = alice.encrypt_application(b"healed after PCS")
  assert_eq(bob.decrypt_application(m2).plaintext, b"healed after PCS")
  assert_true(
    try {
      ignore(attacker_clone.decrypt_application(m2))
      false
    } catch {
      _ => true
    },
  )
  // Even if attacker tries to process Bob's epoch-2 commit (as Bob!), attacker cannot
  // decrypt Bob's own UpdatePath because a sender does not encrypt path_secret to itself!
  assert_true(
    try {
      attacker_clone.process_commit(c2.commit_message)
      false
    } catch {
      _ => true
    },
  )
}

///|
test "KeyPackage with identical init_key and encryption_key is rejected (RFC 9420 §10.1)" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let kp_bundle = @moonmls.generate_key_package(
    suite, b"mallory", b"mallory-seed-001",
  )
  let bad_kp : @types.KeyPackage = {
    ..kp_bundle.key_package,
    init_key: kp_bundle.key_package.leaf_node.encryption_key,
  }
  assert_true(
    try {
      @moonmls.verify_key_package(suite, bad_kp)
      false
    } catch {
      _ => true
    },
  )
}

///|
test "tampered RatchetTree parent_hash fails tree validation" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"ph-room", b"alice", b"ph-seed-alice001",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"ph-seed-bob-0002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"ph-commit-000001",
    b"ph-hpke-00000001",
  )
  let raw_tree = alice.export_ratchet_tree()
  let nodes = @codec.decode_ratchet_tree(raw_tree)
  // Flip a byte in Alice's Commit leaf parent_hash -> parent-hash verification MUST fail!
  let tampered = match nodes[0] {
    Some(Leaf(l)) =>
      match l.leaf_node_source {
        Commit(ph) => {
          nodes[0] = Some(
            Leaf({ ..l, leaf_node_source: Commit(flip_byte(ph, 0)), }),
          )
          @tree.RatchetTree::from_nodes(nodes)
        }
        _ => fail("expected Commit leaf")
      }
    _ => fail("expected Leaf at node 0")
  }
  assert_true(
    try {
      tampered.verify_parent_hashes(suite)
      false
    } catch {
      _ => true
    },
  )
  ignore(c1)
}

///|
test "Forward Secrecy: KeyPackage init_priv is single-use and erased on Welcome join (RFC 9420 §16.4)" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"kp-fs-room", b"alice", b"kp-fs-alice-0001",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"kp-fs-bob-000002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"kp-fs-commit-001",
    b"kp-fs-hpke-00001",
  )
  let welcome = c1.welcome.unwrap()
  assert_false(bob_kp.is_init_priv_erased())
  let bob = @moonmls.Group::join_from_welcome(welcome, bob_kp)
  assert_true(bob_kp.is_init_priv_erased())
  assert_eq(bob.epoch(), 1UL)
  // Re-using the consumed KeyPackageBundle to re-decrypt Welcome MUST fail.
  assert_true(
    try {
      ignore(@moonmls.Group::join_from_welcome(welcome, bob_kp))
      false
    } catch {
      _ => true
    },
  )
}

///|
test "Forward Secrecy: consuming a message erases SecretTree root secret on both sender and receiver" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"fs-audit-room", b"alice", b"fs-audit-alice01",
  )
  // Even in a 1-member group, encrypting gen 0 erases the root secret immediately.
  assert_true(alice.forward_secrecy_audit().secret_tree_root_present)
  ignore(alice.encrypt_application(b"solo-msg"))
  let solo_fs = alice.forward_secrecy_audit()
  assert_false(solo_fs.secret_tree_root_present)
  assert_eq(solo_fs.retained_tree_node_secrets, 0)

  // Add Bob -> Epoch 1 starts with fresh SecretTree; first message erases root on both sides.
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"fs-audit-bob-002")
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"fs-audit-c1-0001",
    b"fs-audit-h1-0001",
  )
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  assert_true(alice.forward_secrecy_audit().secret_tree_root_present)
  assert_true(bob.forward_secrecy_audit().secret_tree_root_present)

  let m0 = alice.encrypt_application(
    b"forward-secret-msg-0",
    reuse_guard=b"\x10\x20\x30\x40",
  )
  assert_false(alice.forward_secrecy_audit().secret_tree_root_present)
  assert_eq(bob.decrypt_application(m0).plaintext, b"forward-secret-msg-0")
  let bob_fs = bob.forward_secrecy_audit()
  assert_false(bob_fs.secret_tree_root_present)
  assert_eq(bob_fs.out_of_order_cached_keys, 0)
  // Replaying m0 after erasure MUST fail.
  assert_true(
    try {
      ignore(bob.decrypt_application(m0))
      false
    } catch {
      _ => true
    },
  )
}

///|
test "Key uniqueness & duplicate join rejection: same-commit, cross-epoch, post-removal, and key collisions (RFC 9420 §7.3, §12.1.1, §12.2)" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"uniq-room", b"alice", b"uniq-seed-alice1",
  )
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"uniq-seed-bob002")
  let carol_kp = @moonmls.generate_key_package(
    suite, b"carol", b"uniq-seed-carol3",
  )

  // 1. Adding the exact same KeyPackage twice in one Commit MUST fail atomically.
  assert_true(
    try {
      ignore(
        alice.commit(
          inline_proposals=[Add(bob_kp.key_package), Add(bob_kp.key_package)],
          b"uniq-c0-00000001",
          b"uniq-h0-00000001",
        ),
      )
      false
    } catch {
      _ => true
    },
  )
  assert_eq(alice.epoch(), 0UL)
  assert_eq(alice.member_count(), 1)

  // 2. Normal join of Bob succeeds.
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"uniq-c1-00000001",
    b"uniq-h1-00000001",
  )
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)
  assert_eq(alice.epoch(), 1UL)
  assert_eq(alice.member_count(), 2)
  assert_eq(bob.epoch_authenticator(), alice.epoch_authenticator())

  // 3. Re-adding the same KeyPackage in a subsequent epoch MUST fail (both commit & propose).
  assert_true(
    try {
      ignore(
        alice.commit(
          inline_proposals=[Add(bob_kp.key_package)],
          b"uniq-c2-00000001",
          b"uniq-h2-00000001",
        ),
      )
      false
    } catch {
      _ => true
    },
  )
  assert_true(
    try {
      ignore(alice.propose(Add(bob_kp.key_package)))
      false
    } catch {
      _ => true
    },
  )
  assert_eq(alice.epoch(), 1UL)
  assert_eq(alice.member_count(), 2)

  // 4. Even a brand-new KeyPackage with a duplicate signature_key (same seed -> same keys) MUST fail.
  let bob_kp_same_seed = @moonmls.generate_key_package(
    suite,
    b"bob-impersonator",
    b"uniq-seed-bob002",
    not_after=4102444801UL,
  )
  assert_true(
    try {
      ignore(
        alice.commit(
          inline_proposals=[Add(bob_kp_same_seed.key_package)],
          b"uniq-c2-00000002",
          b"uniq-h2-00000002",
        ),
      )
      false
    } catch {
      _ => true
    },
  )

  // 5. Inverted KeyPackage lifetime (not_before > not_after) MUST fail verification.
  let bad_lt = @moonmls.generate_key_package(
    suite,
    b"expired",
    b"uniq-seed-exp005",
    not_before=200UL,
    not_after=100UL,
  )
  assert_true(
    try {
      @moonmls.verify_key_package(suite, bad_lt.key_package)
      false
    } catch {
      _ => true
    },
  )

  // 6. Duplicate Remove of same leaf in one Commit MUST fail.
  assert_true(
    try {
      ignore(
        alice.commit(
          inline_proposals=[Remove(1U), Remove(1U)],
          b"uniq-c2-00000003",
          b"uniq-h2-00000003",
        ),
      )
      false
    } catch {
      _ => true
    },
  )

  // 7. Remove Bob -> replaying Bob's old KeyPackage AFTER removal MUST STILL fail!
  ignore(
    alice.commit(
      inline_proposals=[Remove(1U)],
      b"uniq-c2-00000004",
      b"uniq-h2-00000004",
    ),
  )
  assert_eq(alice.epoch(), 2UL)
  assert_eq(alice.member_count(), 1)
  assert_true(
    try {
      ignore(
        alice.commit(
          inline_proposals=[Add(bob_kp.key_package)],
          b"uniq-c3-00000001",
          b"uniq-h3-00000001",
        ),
      )
      false
    } catch {
      _ => true
    },
  )

  // 8. Adding a genuinely fresh KeyPackage (Carol) succeeds cleanly afterwards.
  let c3 = alice.commit(
    inline_proposals=[Add(carol_kp.key_package)],
    b"uniq-c3-00000002",
    b"uniq-h3-00000002",
  )
  let carol = @moonmls.Group::join_from_welcome(c3.welcome.unwrap(), carol_kp)
  assert_eq(carol.epoch(), 3UL)
  assert_eq(carol.epoch_authenticator(), alice.epoch_authenticator())

  // 9. Cross-member Welcome-joiner defense: even Carol (who joined via Welcome and never saw
  //    Dave's original Add) MUST reject replaying Dave's old KeyPackage after removing Dave!
  let dave_kp = @moonmls.generate_key_package(
    suite, b"dave", b"uniq-seed-dave04",
  )
  let c4 = alice.commit(
    inline_proposals=[Add(dave_kp.key_package)],
    b"uniq-c4-00000001",
    b"uniq-h4-00000001",
  )
  carol.process_commit(c4.commit_message)
  let c5 = carol.commit(
    inline_proposals=[Remove(2U)],
    b"uniq-c5-00000001",
    b"uniq-h5-00000001",
  )
  alice.process_commit(c5.commit_message)
  // Carol tries to replay dave_kp after removing Dave -> MUST fail (consumed leaf encryption_key & kpref)!
  assert_true(
    try {
      ignore(
        carol.commit(
          inline_proposals=[Add(dave_kp.key_package)],
          b"uniq-c6-00000001",
          b"uniq-h6-00000001",
        ),
      )
      false
    } catch {
      _ => true
    },
  )
  // Even a brand-new member Erin who joined alongside Dave in the same Welcome must reject replaying dave_kp!
  let erin_kp = @moonmls.generate_key_package(
    suite, b"erin", b"uniq-seed-erin05",
  )
  let dave2_kp = @moonmls.generate_key_package(
    suite, b"dave", b"uniq-seed-dave06",
  )
  let c6 = alice.commit(
    inline_proposals=[Add(erin_kp.key_package), Add(dave2_kp.key_package)],
    b"uniq-c6-00000002",
    b"uniq-h6-00000002",
  )
  carol.process_commit(c6.commit_message)
  let erin = @moonmls.Group::join_from_welcome(c6.welcome.unwrap(), erin_kp)
  let dave2_leaf = match erin.members().search_by(pair => pair.1 == b"dave") {
    Some(idx) => erin.members()[idx].0
    None => fail("dave not found")
  }
  ignore(
    erin.commit(
      inline_proposals=[Remove(dave2_leaf)],
      b"uniq-c7-00000001",
      b"uniq-h7-00000001",
    ),
  )
  assert_true(
    try {
      ignore(
        erin.commit(
          inline_proposals=[Add(dave2_kp.key_package)],
          b"uniq-c8-00000001",
          b"uniq-h8-00000001",
        ),
      )
      false
    } catch {
      _ => true
    },
  )
}
