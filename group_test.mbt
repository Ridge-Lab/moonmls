///|
test "full 4-member multi-epoch MLS lifecycle: create, add, welcome, E2EE, PCS update, PSK, remove" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let gid = b"moonmls-room-1"

  // Epoch 0: Alice creates the group.
  let alice = @moonmls.Group::create(suite, gid, b"alice", b"seed-alice-00001")
  assert_eq(alice.epoch(), 0UL)
  assert_eq(alice.member_count(), 1)

  // Bob and Carol publish KeyPackages.
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"seed-bob-0000002")
  let carol_kp = @moonmls.generate_key_package(
    suite, b"carol", b"seed-carol-00003",
  )

  // Epoch 1: Alice adds Bob and Carol in a single Commit + Welcome.
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package), Add(carol_kp.key_package)],
    b"ls-commit-1-0000",
    b"hpke-commit-1-00",
  )
  assert_eq(alice.epoch(), 1UL)
  assert_eq(alice.member_count(), 3)
  let welcome1 = match c1.welcome {
    Some(w) => w
    None => fail("expected Welcome for added members")
  }
  let bob = @moonmls.Group::join_from_welcome(welcome1, bob_kp)
  let carol = @moonmls.Group::join_from_welcome(welcome1, carol_kp)
  assert_eq(bob.epoch_authenticator(), alice.epoch_authenticator())
  assert_eq(carol.epoch_authenticator(), alice.epoch_authenticator())
  assert_eq(
    alice.export_secret("chat-key", b"v1", 32),
    carol.export_secret("chat-key", b"v1", 32),
  )

  // Encrypted E2EE messaging + out-of-order decryption + replay rejection.
  let m1 = alice.encrypt_application(
    b"hello bob and carol",
    authenticated_data=b"msg-1",
    reuse_guard=b"\x01\x02\x03\x04",
    padding_len=16,
  )
  let m2 = alice.encrypt_application(
    b"second message",
    reuse_guard=b"\x05\x06\x07\x08",
  )
  // Bob decrypts out of order (m2 before m1).
  let d2 = bob.decrypt_application(m2)
  assert_eq(d2.plaintext, b"second message")
  assert_eq(d2.sender_leaf, 0U)
  assert_eq(d2.generation, 1U)
  let d1 = bob.decrypt_application(m1)
  assert_eq(d1.plaintext, b"hello bob and carol")
  assert_eq(d1.authenticated_data, b"msg-1")
  assert_eq(d1.generation, 0U)
  // Replay MUST be rejected.
  let replayed = try {
    ignore(bob.decrypt_application(m1))
    false
  } catch {
    _ => true
  }
  assert_true(replayed)

  // Epoch 2: Bob performs an Update proposal (PCS) and Carol commits with an external PSK + adding Dave!
  let psk_id_bytes = b"org-shared-secret-2026"
  let psk_val = @crypto.deterministic_bytes(suite, b"psk-master", "psk", 32)
  alice.register_external_psk(psk_id_bytes, psk_val)
  bob.register_external_psk(psk_id_bytes, psk_val)
  carol.register_external_psk(psk_id_bytes, psk_val)

  let (upd_msg, _) = bob.propose_update(
    b"bob-fresh-seed-2",
    reuse_guard=b"\xaa\xbb\xcc\xdd",
    encrypted=true,
  )
  ignore(alice.stage_proposal(upd_msg))
  ignore(carol.stage_proposal(upd_msg))

  let dave_kp = @moonmls.generate_key_package(
    suite, b"dave", b"seed-dave-000004",
  )
  let psk_prop : @types.PreSharedKeyID = {
    psk: External(psk_id_bytes),
    psk_nonce: b"nonce-epoch2-0000000000000000000",
  }
  let c2 = carol.commit(
    inline_proposals=[Add(dave_kp.key_package), PreSharedKey(psk_prop)],
    b"ls-commit-2-0000",
    b"hpke-commit-2-00",
    encrypted=true,
  )
  alice.process_commit(c2.commit_message)
  bob.process_commit(c2.commit_message)
  let dave_psks : Map[Bytes, Bytes] = Map([])
  dave_psks[psk_id_bytes] = psk_val
  let dave = @moonmls.Group::join_from_welcome(
    match c2.welcome {
      Some(w) => w
      None => fail("expected Welcome for Dave")
    },
    dave_kp,
    external_psks=dave_psks,
  )
  assert_eq(alice.epoch(), 2UL)
  assert_eq(bob.epoch_authenticator(), carol.epoch_authenticator())
  assert_eq(alice.epoch_authenticator(), carol.epoch_authenticator())
  assert_eq(dave.epoch_authenticator(), carol.epoch_authenticator())

  // Epoch 3: Dave removes Bob; Alice and Carol stay synchronized and Bob cannot read epoch 3.
  let c3 = dave.commit(
    inline_proposals=[Remove(bob.leaf_index())],
    b"ls-commit-3-0000",
    b"hpke-commit-3-00",
  )
  alice.process_commit(c3.commit_message)
  carol.process_commit(c3.commit_message)
  assert_eq(alice.member_count(), 3)
  assert_eq(alice.epoch_authenticator(), dave.epoch_authenticator())
  assert_eq(carol.epoch_authenticator(), dave.epoch_authenticator())
  let bob_removed = try {
    bob.process_commit(c3.commit_message)
    false
  } catch {
    _ => true
  }
  assert_true(bob_removed)

  let m3 = dave.encrypt_application(b"post-removal confidential message")
  assert_eq(
    alice.decrypt_application(m3).plaintext,
    b"post-removal confidential message",
  )
  assert_eq(
    carol.decrypt_application(m3).plaintext,
    b"post-removal confidential message",
  )

  // Epoch 4: Eve joins externally using GroupInfo (RFC 9420 §12.4.3.2) without any Welcome!
  let (eve, ext_commit) = @moonmls.Group::join_external(
    c3.group_info,
    b"eve",
    b"seed-eve-0000005",
    b"ls-ext-join-0004",
    b"hpke-ext-join-04",
  )
  alice.process_commit(ext_commit)
  carol.process_commit(ext_commit)
  dave.process_commit(ext_commit)
  assert_eq(eve.epoch(), 4UL)
  assert_eq(alice.epoch_authenticator(), eve.epoch_authenticator())
  assert_eq(carol.epoch_authenticator(), eve.epoch_authenticator())
  assert_eq(dave.epoch_authenticator(), eve.epoch_authenticator())
  let m4 = eve.encrypt_application(b"joined via RFC 9420 External Commit")
  assert_eq(
    alice.decrypt_application(m4).plaintext,
    b"joined via RFC 9420 External Commit",
  )
}
